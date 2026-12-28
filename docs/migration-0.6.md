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

## `body_management` on methods read from an image

Earlier versions set `Method::body_management` to `BodyManagement::Unmanaged` for
managed methods and to `BodyManagement::Managed` for unmanaged ones. The reader now
follows ECMA-335 II.23.1.11: ordinary IL methods are `Managed`. This compiles without
changes, so search for uses of the field and remove any inversion:

```rust
// Before
let unmanaged = matches!(method.body_management, BodyManagement::Managed);

// After
let unmanaged = matches!(method.body_management, BodyManagement::Unmanaged);
```

The writer has not changed. Code that set the field to `Managed` on every method
before writing an assembly it had read should stop doing so, because that now clears
the flag on methods that are really unmanaged.

## Other values that are read differently

These changes compile without edits. Remove code that works around the old values:

- `Property::runtime_special_name` was true for properties with a default value. It now
  reflects the `RTSpecialName` flag.
- `File::has_metadata` was right when reading but was written inverted. Files are now
  written with the value of the field.
- `TypeImplementation::ModuleFile { type_def, .. }` counts from zero, like every other
  `TypeIndex`. It used to hold the metadata row, which counts from one.
- `Field::initial_value` held everything from the start of the data to the end of the
  section. It now ends at the size of the field's type if that is a primitive type of a
  fixed size or a type in the same module with an explicit `class_size`. In other cases
  it is unchanged, so code that needs an exact length must still compute it.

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

## New fields for metadata that used to be dropped

This information used to be dropped when an assembly was read, and so was missing when it
was written back. It now has public fields:

| Type | New field | Value that keeps the old behavior |
| --- | --- | --- |
| `Method` | `aggressive_inlining`, `aggressive_optimization` | `false` |
| `PInvoke` | `best_fit_mapping`, `throw_on_unmappable_char` | `None` |
| `generic::SpecialConstraint` | `allow_by_ref_like` | `false` |
| `ExplicitLayout` | `packing_size` | `0` |
| `ExternalFieldReference` | `by_ref` | `false` |

The constructors and `Default` set those values. Code that builds one of
these types with a struct literal that lists every field must add them:

```rust
// Before
let method = Method { no_optimization: false, runtime_async: false, /* ... */ };

// After
let method = Method {
    no_optimization: false,
    aggressive_inlining: false,
    aggressive_optimization: false,
    runtime_async: false,
    /* ... */
};
```

## Fixed-size marshalling descriptors

`MarshalSpec` has two new variants, `FixedString { length }` and
`FixedArray { length, element_type }`, for `UnmanagedType.ByValTStr` and
`UnmanagedType.ByValArray`. The size used to be dropped. Exhaustive matches must handle
them, and code that looks for the old values must look for the new ones:

```rust
// Before
matches!(spec, MarshalSpec::Primitive(NativeIntrinsic::FixedSysString))

// After
matches!(spec, MarshalSpec::FixedString { .. })
```

In `MarshalSpec::Array`, `length_parameter` is now `None` when the file marks the index
as unspecified, which is how C# writes `SizeConst` without `SizeParamIndex`. It used to be
`Some(0)`. Writing `additional_elements` without `length_parameter` is no longer an error.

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

Rust 1.85.1 remains the minimum supported compiler.
