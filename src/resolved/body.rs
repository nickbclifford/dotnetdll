use super::{
    il::Instruction,
    types::{LocalVariable, MethodType},
};

/// Header settings for a resolved IL method body.
///
/// This controls the method-body header emitted when writing a [`Method`] to a PE/CLI image.
/// See ECMA-335, II.25.4.2.
///
/// The physical method-body header encoding is represented by [`crate::binary::method::Header`].
#[derive(Debug, Clone)]
pub struct Header {
    /// If `true`, all locals are zero-initialized before the first instruction executes.
    ///
    /// This corresponds to the ILAsm `.locals init` directive.
    pub initialize_locals: bool,
    /// Maximum evaluation-stack depth (`maxstack`) required by this method body.
    ///
    /// The default is `8`, which is the implicit stack limit used by tiny method headers.
    /// See ECMA-335, II.25.4.2.
    pub maximum_stack_size: usize,
    /// Local-variable declarations for the method body.
    ///
    /// These are encoded as a local-variable signature when the assembly is written.
    pub local_variables: Vec<LocalVariable>,
}
impl Default for Header {
    fn default() -> Self {
        Self {
            initialize_locals: false,
            maximum_stack_size: 8,
            local_variables: vec![],
        }
    }
}

/// A managed method body.
///
/// This is the high-level representation stored in
/// [`crate::resolved::members::Method::body`]. That field is typically `None` for abstract
/// methods and external (for example, P/Invoke) methods that do not carry an IL body.
///
/// The physical method-body encoding is represented by [`crate::binary::method::Method`].
#[derive(Debug, Clone, Default)]
pub struct Method {
    /// Header metadata for the method body.
    pub header: Header,
    /// Instruction stream for the method.
    pub instructions: Vec<Instruction>,
    /// Additional method data sections (for example, exception handlers).
    pub data_sections: Vec<DataSection>,
    /// Where the instructions were in the image this body was read from.
    ///
    /// `None` for a body built in memory, which has no byte offsets until it is written. The
    /// reader always sets `Some`, including for an empty body.
    ///
    /// The offsets describe [`Self::instructions`] as decoded and do not follow edits to it.
    /// Set this to `None` after changing the instruction list, including when a new body takes
    /// its remaining fields from a decoded one with `..`.
    ///
    /// Writing ignores this field. The writer lays out the instructions itself and chooses its own
    /// short or long encodings, so offsets can differ even when a body is written back unedited.
    /// Parse the written image to get its offsets.
    pub decoded_offsets: Option<InstructionOffsets>,
}
impl Method {
    /// Creates a method body with no locals and default [`Header`] settings.
    pub fn new(instructions: Vec<Instruction>) -> Self {
        Self {
            instructions,
            ..Method::default()
        }
    }

    /// Creates a method body with explicit locals.
    ///
    /// This stores `locals` in [`Header::local_variables`] and sets
    /// [`Header::initialize_locals`] to `true`.
    pub fn with_locals(locals: Vec<LocalVariable>, instructions: Vec<Instruction>) -> Self {
        let mut m = Method::new(instructions);
        m.header.local_variables = locals;
        m.header.initialize_locals = true;
        m
    }
}

/// Byte offsets of the instructions in a decoded method body.
///
/// Offsets count from the first byte of IL, after the method header, as in stack traces, PDB
/// sequence points and the clauses in [`crate::binary::method::Exception`]. Only the reader creates
/// this type; see [`Method::decoded_offsets`].
///
/// # Examples
///
/// ```rust
/// use dotnetdll::prelude::*;
///
/// # fn main() -> Result<(), DLLError> {
/// # let mut res = Resolution::new(Module::new("example.dll"));
/// # let class = res.push_type_definition(TypeDefinition::new(None, "Example"));
/// # let method = res.push_method(
/// #     class,
/// #     Method::new(
/// #         Accessibility::Public,
/// #         msig! { static int () },
/// #         "Answer",
/// #         Some(body::Method::new(asm! { LoadConstantInt32 42; Return; })),
/// #     ),
/// # );
/// # let bytes = res.write(WriteOptions::default())?;
/// # let res = Resolution::parse(&bytes, ReadOptions::default())?;
/// // ldc.i4.s 42; ret
/// let body = res.method_body(method)?;
/// let offsets = body.decoded_offsets.as_ref().unwrap();
/// assert_eq!(offsets.as_slice(), [0, 2]);
/// assert_eq!(offsets.index_at(2), Some(1));
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstructionOffsets {
    // Strictly increasing, since every instruction takes at least one byte.
    starts: Vec<usize>,
    code_size: usize,
}
impl InstructionOffsets {
    /// Lays instructions of the given sizes end to end.
    pub(crate) fn from_sizes(sizes: impl IntoIterator<Item = usize>) -> Self {
        let mut code_size = 0;
        let starts = sizes
            .into_iter()
            .map(|size| {
                let start = code_size;
                code_size += size;
                start
            })
            .collect();
        Self { starts, code_size }
    }

    /// Returns the byte offset of the instruction at `index`, or `None` if there is no such
    /// instruction.
    ///
    /// The offset of a prefixed instruction is that of its first prefix.
    pub fn get(&self, index: usize) -> Option<usize> {
        self.starts.get(index).copied()
    }

    /// Returns the index of the instruction that starts at `offset`.
    ///
    /// Returns `None` for an offset inside an instruction, including the opcode after a prefix, and
    /// for the end of the code.
    pub fn index_at(&self, offset: usize) -> Option<usize> {
        self.starts.binary_search(&offset).ok()
    }

    /// Returns the byte offset of every instruction, in the order of [`Method::instructions`].
    pub fn as_slice(&self) -> &[usize] {
        &self.starts
    }

    /// Returns the size of the IL in bytes.
    ///
    /// This is the byte offset of the end of an [`Exception`] region that runs to the end of the
    /// method, where the region's end index equals the number of instructions.
    pub fn code_size(&self) -> usize {
        self.code_size
    }
}

/// A method-body data section.
///
/// Exception-handler sections map to CLI exception clauses. The section layout is defined in
/// ECMA-335, II.25.4.5.
///
/// The physical encoding is represented by [`crate::binary::method::DataSection`].
#[derive(Debug, Clone)]
pub enum DataSection {
    /// A section kind not currently interpreted by `dotnetdll`, preserved by shape only.
    Unrecognized { fat: bool, size: usize },
    /// Exception-handler clauses attached to the method body.
    ExceptionHandlers(Vec<Exception>),
}

/// A single exception-handling clause.
///
/// Handler semantics are defined by the CLI exception model (ECMA-335, I.12.4.2), while the
/// corresponding method data-section encoding uses ECMA-335, II.25.4.5.
///
/// The physical encoding is represented by [`crate::binary::method::Exception`].
#[derive(Debug, Clone)]
pub struct Exception {
    /// Clause kind (`catch`, `filter`, `finally`, or `fault`).
    pub kind: ExceptionKind,
    /// Start of the protected `try` region as an instruction index.
    pub try_offset: usize,
    /// Length of the `try` region in number of instructions.
    pub try_length: usize,
    /// Start of the handler region as an instruction index.
    pub handler_offset: usize,
    /// Length of the handler region in number of instructions.
    pub handler_length: usize,
}

/// Exception-handler behavior for an [`Exception`] clause.
///
/// Conceptual behavior is defined in ECMA-335, I.12.4.2. Binary clause tags and payload layout are
/// defined in ECMA-335, II.25.4.5.
#[derive(Debug, Clone)]
pub enum ExceptionKind {
    /// Catches exceptions assignable to the given type.
    TypedException(MethodType),
    /// Uses a user-defined filter block; `offset` is the filter start instruction index.
    Filter { offset: usize },
    /// Runs when control leaves the protected region, whether normally or due to an exception.
    Finally,
    /// Runs only when an exception leaves the protected region (unlike [`Self::Finally`]).
    Fault,
}
