# Migrating to dotnetdll 0.6

Update the dependency requirement:

```toml
[dependencies]
dotnetdll = "0.6"
```

## `readonly.` calls

`resolved::il::Instruction` has two new variants, `CallReadonly(MethodSource)` and
`CallVirtualReadonly(MethodSource)`. They represent `readonly.` before a `call` or
`callvirt` to the `Address` method of an array type. Bodies that contain one used
to fail to decode.

Exhaustive matches must handle both. A consumer that has no use for the prefix can
treat them as the unprefixed calls:

```rust
// Before
match instruction {
    Instruction::Call { param0: method, .. } => call(method),
    Instruction::CallVirtual { param0: method, .. } => call_virtual(method),
    // ...
}

// After
match instruction {
    Instruction::Call { param0: method, .. } | Instruction::CallReadonly(method) => call(method),
    Instruction::CallVirtual { param0: method, .. } | Instruction::CallVirtualReadonly(method) => {
        call_virtual(method)
    }
    // ...
}
```

A consumer that executes IL should not do that. `readonly.` tells `Address` to skip
its exact element-type check, so an `object[,]` reference to a `string[,]` works with
the prefix and throws `ArrayTypeMismatchException` without it. The library does not
check that the callee is `Address`; the consumer must.

Exhaustive matches on `binary::il::Instruction` must handle `ReadonlyCall` and
`ReadonlyCallvirt`, whose operand is the method token:

```rust
// Before
match instruction {
    il::Instruction::ReadonlyLdelema(token) => visit(token),
    // ...
}

// After
match instruction {
    il::Instruction::ReadonlyLdelema(token)
    | il::Instruction::ReadonlyCall(token)
    | il::Instruction::ReadonlyCallvirt(token) => visit(token),
    // ...
}
```

`readonly.` together with another prefix is still an error when reading.

`Instruction::opcode` numbers the variants in declaration order, so its values
change for the variants declared after `CallConstrainedTail`. Tables indexed by
`opcode` and sized by `Instruction::VARIANT_COUNT` need only a rebuild. Do not reuse
values stored by an earlier version.

## Offsets on decoded method bodies

`resolved::body::Method` has a new field, `decoded_offsets`. It is `Some` for a body
read from an image and `None` for one built in memory. `Method::new`,
`Method::with_locals` and `..Default::default()` set it to `None`. A literal that lists
every field must add it:

```rust
// Before
let method = body::Method {
    header,
    instructions,
    data_sections,
};

// After
let method = body::Method {
    header,
    instructions,
    data_sections,
    decoded_offsets: None,
};
```

So must a pattern that lists every field:

```rust
// Before
let body::Method { header, instructions, data_sections } = method;

// After
let body::Method { header, instructions, data_sections, .. } = method;
```

The field replaces code that decodes the raw body to find where an instruction
starts:

```rust
// Before
let raw = dll.get_method(&method_def)?;
let mut next = 0;
let offsets: Vec<usize> = raw
    .body
    .iter()
    .map(|instruction| {
        let offset = next;
        next += instruction.bytesize();
        offset
    })
    .collect();
let il_offset = offsets.get(index).copied();

// After
let il_offset = resolution
    .method_body(method)?
    .decoded_offsets
    .as_ref()
    .and_then(|offsets| offsets.get(index));
```

The offsets do not follow edits. Set the field to `None` after changing
`instructions`. The writer ignores it and lays out its own offsets, which can differ
even for an unedited body because it chooses between short and long encodings itself.

## Sealed heap traits

`binary::heap::Reader` and `binary::heap::Writer` can no longer be implemented
outside the crate. Importing them, calling their methods and using them as bounds
work as before. Replace an implementation with a type that has its own methods:

```rust
// Before
impl<'a> Reader<'a> for CachedStrings<'a> {
    type Index = index::String;
    type Value = &'a str;
    const NAME: &'static str = "#Strings";

    fn new(bytes: &'a [u8]) -> Self { /* ... */ }
    fn at_index(&self, idx: index::String) -> Result<&'a str, DLLError> { /* ... */ }
}

// After
impl<'a> CachedStrings<'a> {
    fn new(inner: StringsReader<'a>) -> Self { /* ... */ }
    fn at_index(&self, idx: index::String) -> Result<&'a str, DLLError> { /* ... */ }
}
```

Rust 1.85.1 remains the minimum supported compiler. The `dotnetdll-macros`
dependency remains at 0.2.2.
