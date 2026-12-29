# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

While the crate is pre-1.0, the public API may change between minor versions.

## [Unreleased]

## [0.6.0] - 2026-12-28

See the [0.6 migration guide](docs/migration-0.6.md) for before-and-after code.

### Added

- `Instruction::CallReadonly(MethodSource)` and
  `Instruction::CallVirtualReadonly(MethodSource)` represent `readonly.` on
  `call` and `callvirt`, which ECMA-335 III.2.3 allows for the `Address` method of
  an array type. C# emits it for expressions such as `a[i, j].ToString()` when the
  element type is a type parameter. Earlier versions failed to decode any body
  that contained it. The callee is not checked.
- `body::Method::decoded_offsets` holds the byte offset of each instruction in a
  body read from an image, as a new `body::InstructionOffsets`. It is `None` for
  a body built in memory. The writer ignores it and lays out its own offsets.
- `Method::aggressive_inlining` (0x0100) and `Method::aggressive_optimization` (0x0200)
  read and write the implementation flags that .NET defines in addition to ECMA-335.
  They used to be lost when an assembly was read and written back.
- `PInvoke::best_fit_mapping` and `PInvoke::throw_on_unmappable_char` hold the
  `DllImport` settings of the same names, which used to be lost when an assembly was read
  and written back. Contradictory flags are an error.
- `SpecialConstraint::allow_by_ref_like` represents `allows ref struct` in C#
  (`GenericParameterAttributes.AllowByRefLike`, 0x0020), which used to be lost when an assembly
  was read and written back. `SpecialConstraint::is_empty` and `generic::show_constraints`
  take it into account.
- `ExplicitLayout::packing_size` holds `StructLayout.Pack` of a type with an explicit layout,
  which used to be lost when an assembly was read and written back.
- `ExternalFieldReference::by_ref` tells whether the field is a `ref` field, like
  `Field::by_ref`. C# refers to the fields of a generic `ref struct` this way. The
  information used to be lost when an assembly was read and written back.
- `MarshalSpec::FixedString` and `MarshalSpec::FixedArray` hold the size of a string or array
  that is stored in place in a structure (`UnmanagedType.ByValTStr` and `ByValArray`). The
  size used to be lost when an assembly was read and written back.

### Changed

- **Breaking:** the public resolved and binary IL instruction enums have new
  variants. Exhaustive matches must handle `CallReadonly` and
  `CallVirtualReadonly`, or `ReadonlyCall` and `ReadonlyCallvirt` in
  `binary::il`. `Instruction::VARIANT_COUNT` and the values returned by
  `Instruction::opcode` change with them.
- **Breaking:** `body::Method` has a new public field. Struct literals that list
  every field must add `decoded_offsets: None`, and patterns that list every
  field must add it or `..`.
- **Breaking:** `binary::heap::Reader` and `binary::heap::Writer` are sealed and
  cannot be implemented outside the crate. Calling them is unaffected.
- `Field::initial_value` ends at the size of the field's type when that is a primitive
  type of a fixed size or a type in the same module with an explicit `class_size`, as C#
  emits for array and span data. It used to hold everything up to the end of the section, so
  each read and rewrite made the file larger.
- **Breaking:** `Method` has two new public fields. Struct literals must add
  `aggressive_inlining: false` and `aggressive_optimization: false`.
- **Breaking:** `PInvoke` has two new public fields. Struct literals must add
  `best_fit_mapping: None` and `throw_on_unmappable_char: None`.
- **Breaking:** `generic::SpecialConstraint` has a new public field. Struct literals must add
  `allow_by_ref_like: false` or `..Default::default()`.
- **Breaking:** `ExplicitLayout` has a new public field. Struct literals must add
  `packing_size: 0`, and patterns that list every field must add it or `..`.
- **Breaking:** `ExternalFieldReference` has a new public field. Struct literals must add
  `by_ref: false`.
- **Breaking:** `MarshalSpec` has two new variants. Descriptors that were read as
  `Primitive(FixedSysString)` or `Primitive(FixedArray)` use them when they have a size.
- `MarshalSpec::Array` can have `additional_elements` without a `length_parameter`, which
  is how C# writes `MarshalAs(UnmanagedType.LPArray, SizeConst = n)`. The reader used to
  return `Some(0)` as the parameter, and a rewrite made the first parameter count.

### Fixed

- **Breaking:** the reader sets `Method::body_management` to `Managed` when the
  `Unmanaged` implementation flag (0x0004) is clear and to `Unmanaged` when it is
  set, as ECMA-335 II.23.1.11 defines. Earlier versions returned the opposite value
  for every method. The writer was already correct, so reading an assembly and
  writing it back marked its managed methods as unmanaged, and .NET refused to run
  them. Remove any code that compensates for the inverted value.
- A long run of instruction prefixes in a method body no longer overflows the stack
  and aborts the process. ECMA-335 III.2 defines six prefixes and no instruction
  takes one twice, so decoding returns an error at the seventh. `dotnetdll-macros`
  generates this parser; the fix is in `dotnetdll-macros` 0.2.3, which this version requires.
- Writing a body whose exception regions or filter start lie outside its
  instructions returns `ResolveError::IndexOutOfRange` instead of panicking. A region
  may still end at the instruction count.
- Writing a branch or `switch` target of 2^32 or more returns the same error. It used
  to be truncated to 32 bits, which could turn it into a valid target.
- A zero-length `#US` entry reads as the empty string. Earlier versions wrote
  `ldstr ""` as index 0, which is such an entry, and could not decode it again: debug
  builds panicked and release builds returned an error.
- `ldstr ""` is written with a `#US` entry of its own, as ECMA-335 II.24.2.4 requires.
  Index 0 made .NET throw `BadImageFormatException` ("No string associated with
  token") when it compiled the method.
- `#GUID` index 0 reads as the all-zero GUID, as in CoreCLR, so a module without an
  MVID can be loaded. It used to panic in debug builds and return an error in
  release builds.
- `ResolvedDebug::show` prints the rank and bounds of a multidimensional array in
  ilasm syntax, such as `int[,]` or `int[1...2,6...8]`. It used to print a rank-2
  array as `int[][]`, which is an array of arrays. C# encodes `int[,]` with explicit
  zero lower bounds, which print as `int[0...,0...]`.
- The writer records the enclosing type of a nested type. It used to write the row
  before it, so a type nested in the first type of a module was written as nested in
  `<Module>`. .NET then refused to let a method use the private class that C# nests for a
  capturing lambda, an iterator or an async method.
- The writer sets `ContainsNoMetaData` (0x0001) on files whose `File::has_metadata` is
  false, as ECMA-335 II.23.1.6 defines and as the reader expects. It used to set the
  flag on files that do contain metadata.
- `Property::runtime_special_name` reads `RTSpecialName` (0x0400), as ECMA-335
  II.23.1.14 defines and as the writer writes it. It used to read `HasDefault` (0x1000), so it
  was true for properties with a default value and false for those with the flag.
- A type that extends or implements a generic instantiation, such as `IEnumerable<int>`,
  can be written. It used to fail with "attempted to use type of unknown value kind
  inside a signature".
- Types that have no methods, or only property and event accessors, no longer break the
  method lists around them. Their `MethodList` was always 1, so the previous type lost its
  methods and most such modules, including any with an enum after a class, could not
  be read back.
- Constraints and custom attributes stay on their generic parameter, and custom
  attributes stay on their interface implementation, generic constraint and security
  declaration. The writer sorts these tables as ECMA-335 II.22 requires, but did not
  update the rows that refer to them, so a constraint could move to a parameter
  of another type or method.
- The interfaces of a type are written in the order of `TypeDefinition::implements`. They used
  to be sorted by their metadata index. The order decides between variant
  interfaces (ECMA-335 II.12.2).
- The writer aligns `Field::initial_value` data to 8 bytes. C# reads constant spans
  in place, which needs the alignment of the element type.
- `Constraint::custom_modifiers` is written when the constraint is not a generic type. The
  modifiers were dropped, so `where T : unmanaged` in C# became `where T : struct`.
- `MarshalSpec::Array` is written with the `NATIVE_TYPE_ARRAY` tag (0x2A) that ECMA-335
  II.23.4 requires. Without it, the descriptor could not be read back, or was read as its
  element type.
- Reading a type whose layout flags are 0x18 returns `ValidityError::BadFlags` instead of
  panicking. ECMA-335 does not define the value, and .NET 11 uses it for extended layouts, which
  dotnetdll cannot represent yet.
- Decoding an exception clause whose offset plus length exceeds 32 bits returns
  `ResolveError::IndexOutOfRange`. It used to panic in debug builds and could return a region
  with a length near `usize::MAX` in release builds.
- Decoding a `switch` allocates its table only if the table fits in the remaining bytes. A
  malformed count could request up to 16 GiB. This fix is in `dotnetdll-macros` 0.2.3 too.
- Truncated field, local variable and marshalling signatures return an error instead of
  panicking.
- Row counts of metadata tables and element counts of property, local variable, generic method
  and generic type signatures no longer reserve more memory than the input could fill. A
  malformed count could abort the process.
- A metadata stream whose offset or size lies outside its section is an error instead of a
  panic.
- `TypeImplementation::ModuleFile::type_def` is a zero-based index when reading and writing, as
  documented. It used to be one too high when read and was written one too low. The reader
  also checked it against the types of the wrong module, so it refused assemblies whose
  other modules have more types than the main one.

## [0.5.2] - 2026-12-27

### Added

- `Method::runtime_async` reads and writes the `MethodImplAttributes.Async`
  implementation flag (0x2000) that .NET 11 sets on runtime-async methods.
  Earlier versions dropped the bit on read and could not emit it, so a
  read-and-rewrite of such an assembly turned its methods into ordinary ones
  with a mismatched body. `Method::new` and `Method::constructor` leave the flag clear.

### Compatibility

- **Source breaking:** `Method` has a new public field, so code that builds one
  with a struct literal must add `runtime_async: false`. Code that uses
  `Method::new`, `Method::constructor` or functional update syntax is unaffected.

## [0.5.1] - 2026-11-15

### Added

- `Instruction::CallConstrainedTail` represents `constrained.` and `tail.` on
  a static `call`. Both binary prefix orders are readable; the resolved writer
  emits `constrained.` first.

### Fixed

- Preserve Cdecl and managed vararg tails, omit empty sentinels, reject optional
  tails for incompatible conventions, and return errors for truncated signatures.
- Relocate branches, switches and exception regions from final byte offsets.
- Encode oversized and mixed exception sections correctly and read handler ends
  at code size. Correct the `callvirt` `no.` null-check bit.

### Compatibility

- **Source breaking:** exhaustive matches on the public resolved and binary IL
  enums must handle `CallConstrainedTail`, `ConstrainedTailCall`, and
  `TailConstrainedCall`. Existing `CallConstrained` remains available.
- Invalid optional tails now fail to read or write. Cdecl/managed vararg function-pointer
  signatures now decode with `varargs: Some(...)`, including `Some(vec![])` when
  the optional tail is empty; the wire format cannot distinguish an empty `Some`
  from `None`.
- Standalone binary `method::Exception` writes now use the fat layout to match
  its reader. `dotnetdll-macros` must be released at 0.2.2 before publishing a
  dotnetdll release that depends on it.

## [0.5.0] - 2026-11-15

### Added

- `Instruction::CallVirtualConstrainedTail(MethodType, MethodSource)` represents
  `constrained.` and `tail.` together on a virtual call. The reader accepts both
  prefix orders; the writer emits `constrained.` followed by `tail.`. Existing
  single-prefix variants retain their behavior.
- Regression tests for both prefix orders, branch targets, single-prefix calls,
  and a .NET 10 execution probe.

### Changed

- **Breaking:** the public resolved and binary IL instruction enums have new
  variants. Downstream exhaustive matches must handle them; see the
  [0.5 migration guide](docs/migration-0.5.md).

## [0.4.0] - 2026-11-02

This release adds opt-in metadata heap ownership for faster parsing under Miri
Tree Borrows. Native parsing continues to borrow heap values by default, and
resolved field types and input lifetimes are unchanged. See the
[0.4 migration guide](docs/migration-0.4.md) for the options API change.

### Added

- `ReadOptions::own_heap_values` and `with_own_heap_values`: optionally copy retained
  metadata heap strings and blobs into existing `Cow::Owned` fields, reducing
  alias-tracking costs under Miri Tree Borrows. Zero-copy parsing remains the default;
  lazy attribute accessors honor the selected ownership policy.
- Builder methods for all `ReadOptions` flags and a const `ReadOptions::new()` constructor.
- Self-contained ownership and deferred-body regression tests, with dedicated
  Rust 1.85.1 and pinned Tree Borrows CI jobs.

### Changed

- Store deferred method bodies as validated ranges into one shared input slice,
  reducing live input borrows without copying IL or changing public lifetimes.
- **Breaking:** `ReadOptions` is now `#[non_exhaustive]`. Replace downstream struct
  literals (including those with `..Default::default()`) with `ReadOptions::default()`
  followed by builder calls or field assignments. Const configurations can use
  `ReadOptions::new()` and the same builders. Destructuring patterns must include `..`.

### Fixed

- `ReadOptions::skip_method_bodies` now takes precedence over `lazy_method_bodies`,
  avoiding body validation and deferred body storage when both flags are enabled.
  Other lazy options continue to work independently.

## [0.3.1] - 2026-11-01

### Changed

- Conversion tracing spans now use trace level and omit arguments, avoiding large
  debug dumps of metadata contexts when tracing is enabled.
- Updated dependencies, including Bitfield 0.20, num-derive 0.5, Criterion 0.7,
  and `dotnetdll-macros` 0.2.1 with Syn 3 support and improved derive diagnostics.
  Rust 1.85.1 support is preserved. Object remains on 0.38 because its error type
  is exposed in `DLLError::PERead`; Criterion 0.8 requires Rust 1.86.
- Parser regression fixtures no longer depend on prebuilt example artifacts;
  the toolchain and CI test command are pinned for reproducible checks.

### Fixed

- Metadata table bitmasks now compile on ARM32 by using explicit `u64` shifts
  instead of target-dependent bit views.

## [0.3.0] - 2026-06-23

### Added

- `ReadOptions::lazy_attributes`: defer distribution of custom attributes during
  parsing, resolving them on demand via `Resolution::type_attributes`,
  `Resolution::method_attributes`, `Resolution::field_attributes`, and
  `Resolution::assembly_attributes`.
- `ReadOptions::lazy_property_signatures`: defer property-signature decoding until
  first access via `Resolution::property_signature`.
- Structured error hierarchy: `ParseError`, `ValidityError`, and `ResolveError`,
  surfaced through the new `DLLError::Parse`, `DLLError::Validity`, and
  `DLLError::Resolve` variants.
- `stage-timing` cargo feature and a decode-stage timing benchmark.

### Changed

- Parallelized the decode stages with rayon, including parallel member-reference
  decoding. Parallel sites use a `with_min_len(256)` threshold to avoid
  overhead on small inputs.
- Replaced the lazy-attribute `OnceLock` caches with sparse `FxHashMap`s built at
  construction, and added O(1) reverse maps for method and field attributes.

### Removed

- **Breaking:** removed the legacy `DLLError::CLI(scroll::Error)` and
  `DLLError::Other(&'static str)` variants in favor of the structured categories
  above. See the migration guide in the `DLLError` documentation for the mapping
  from the old variants. Code that only stringifies errors needs no changes.

[Unreleased]: https://github.com/nickbclifford/dotnetdll/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/nickbclifford/dotnetdll/compare/v0.5.2...v0.6.0
[0.5.2]: https://github.com/nickbclifford/dotnetdll/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/nickbclifford/dotnetdll/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/nickbclifford/dotnetdll/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/nickbclifford/dotnetdll/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/nickbclifford/dotnetdll/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/nickbclifford/dotnetdll/compare/v0.2.0...v0.3.0
