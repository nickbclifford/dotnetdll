//! Writing a resolution and reading it back, without a change in between.
//!
//! The tests of compiled assemblies need .NET, and do nothing without it. The one that compiles a
//! program needs SDK 9 or later.
use dotnetdll::{
    binary::heap::{Reader, StringsReader},
    prelude::*,
};

#[path = "round-trip/differences.rs"]
mod differences;
use differences::{differences, row_differences};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// A module with one external assembly, and a type reference for tests that need a base type.
fn module() -> (Resolution<'static>, TypeRefIndex) {
    let mut res = Resolution::new(Module::new("round-trip.dll"));
    res.assembly = Some(Assembly::new("round-trip"));
    let core = res.push_assembly_reference(ExternalAssemblyReference::new("System.Runtime"));
    let object = res.push_type_reference(type_ref! { System.Object in #core });
    (res, object)
}

/// Writes the module, reads it back and checks that nothing changed. Returns the image.
#[track_caller]
fn assert_round_trips(res: &Resolution<'_>) -> Vec<u8> {
    let bytes = res.write(WriteOptions::default()).unwrap();
    let parsed = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    let found = differences(res, &parsed);
    assert!(found.is_empty(), "{}", found.join("\n"));
    bytes
}

fn tables(bytes: &[u8]) -> dotnetdll::binary::metadata::table::Tables {
    DLL::parse(bytes).unwrap().get_logical_metadata().unwrap().tables
}

/// A type that is only named by a token, which does not say whether it is a class.
fn named<T>(ty: TypeRefIndex) -> T
where
    BaseType<T>: Into<T>,
{
    BaseType::from(TypeSource::from(ty)).into()
}

/// An attribute that differs from another when `tag` does.
fn attribute(constructor: MethodRefIndex, tag: u8) -> Attribute<'static> {
    let data = CustomAttributeData {
        constructor_args: vec![FixedArg::Integral(IntegralParam::Int8(tag as i8))],
        named_args: vec![],
    };
    Attribute::new(constructor.into(), data)
}

fn attribute_constructor(res: &mut Resolution<'_>, owner: TypeRefIndex) -> MethodRefIndex {
    let owner: MethodType = named(owner);
    res.push_method_reference(method_ref! { void #owner::.ctor(sbyte) })
}

fn method(name: &'static str) -> Method<'static> {
    Method::new(
        Accessibility::Public,
        msig! { static void () },
        name,
        Some(body::Method::new(vec![Instruction::Return])),
    )
}

#[test]
fn nested_types_keep_their_enclosing_type() {
    let (mut res, object) = module();
    let mut enclosers = vec![];
    for name in ["Outer", "Inner", "Innermost"] {
        let mut ty = TypeDefinition::new(None, name);
        ty.set_extends(object);
        ty.encloser = enclosers.last().copied();
        ty.flags.accessibility = match ty.encloser {
            Some(_) => TypeAccessibility::Nested(Accessibility::Public),
            None => TypeAccessibility::Public,
        };
        enclosers.push(res.push_type_definition(ty));
    }

    let bytes = assert_round_trips(&res);
    // Row 1 is <Module>.
    let rows: Vec<_> = tables(&bytes)
        .nested_class
        .iter()
        .map(|n| (n.nested_class.0, n.enclosing_class.0))
        .collect();
    assert_eq!(rows, [(3, 2), (4, 3)]);
}

#[test]
fn files_keep_whether_they_contain_metadata() {
    let (mut res, _) = module();
    for (name, has_metadata) in [("code.netmodule", true), ("data.txt", false)] {
        res.files.push(File {
            attributes: vec![],
            has_metadata,
            name: name.into(),
            hash_value: vec![1, 2, 3].into(),
        });
    }
    let bytes = assert_round_trips(&res);
    // ContainsMetaData is zero and ContainsNoMetaData is 1 (ECMA-335, II.23.1.6).
    let flags: Vec<_> = tables(&bytes).file.iter().map(|f| f.flags).collect();
    assert_eq!(flags, [0, 1]);
}

#[test]
fn exported_types_refer_to_a_row_of_the_other_module() {
    let (mut res, _) = module();
    res.files.push(File {
        attributes: vec![],
        has_metadata: true,
        name: "code.netmodule".into(),
        hash_value: vec![].into(),
    });
    let file = res.file_index(0).unwrap();
    // The other module can have more types than this one, which only has <Module>. The index is
    // that of a type parsed from there, so row 6.
    let mut other = Resolution::new(Module::new("code.netmodule"));
    for i in 1..=5 {
        other.push_type_definition(TypeDefinition::new(None, format!("Type{i}")));
    }
    let type_def = other.type_definition_index(5).unwrap();
    res.exported_types.push(ExportedType {
        attributes: vec![],
        flags: TypeDefinition::new(None, "").flags,
        name: "Type5".into(),
        namespace: None,
        implementation: TypeImplementation::ModuleFile { type_def, file },
    });
    let bytes = assert_round_trips(&res);
    assert_eq!(tables(&bytes).exported_type[0].type_def_id, 6);
}

#[test]
fn members_keep_their_special_name_flags() {
    let (mut res, object) = module();
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    for (name, special_name, runtime_special_name, default) in [
        ("Neither", false, false, None),
        ("Default", false, false, Some(Constant::Int32(1))),
        ("Special", true, false, None),
        ("RuntimeSpecial", false, true, None),
        ("All", true, true, Some(Constant::Int32(1))),
    ] {
        res.push_field(
            owner,
            Field {
                special_name,
                runtime_special_name,
                default: default.clone(),
                ..Field::static_member(Accessibility::Public, name, ctype! { int })
            },
        );
        res.push_property(
            owner,
            Property {
                special_name,
                runtime_special_name,
                default,
                ..Property::new(true, name, Parameter::value(ctype! { int }))
            },
        );
        res.push_event(
            owner,
            Event {
                special_name,
                runtime_special_name,
                ..Event::new(name, named(object), method("add"), method("remove"))
            },
        );
    }

    let bytes = assert_round_trips(&res);
    // II.23.1.14: SpecialName is 0x0200, RTSpecialName is 0x0400 and HasDefault is 0x1000.
    let flags: Vec<_> = tables(&bytes).property.iter().map(|p| p.flags).collect();
    assert_eq!(flags, [0, 0x1000, 0x0200, 0x0400, 0x1600]);
}

#[test]
fn generic_base_types_and_interfaces_can_be_written() {
    let (mut res, object) = module();
    let base = res.push_type_definition(TypeDefinition::new(None, "Base`1"));
    res[base].generic_parameters.push(generic::Generic::new("T"));
    res[base].set_extends(object);
    let interface = res.push_type_definition(TypeDefinition::new(None, "IInterface`1"));
    res[interface].generic_parameters.push(generic::Generic::new("T"));
    res[interface].flags.kind = Kind::Interface;

    let derived = res.push_type_definition(TypeDefinition::new(None, "Derived"));
    res[derived].set_extends(TypeSource::generic(base, vec![ctype! { int }]));
    res[derived].add_implementation(TypeSource::generic(interface, vec![ctype! { string }]));
    assert_round_trips(&res);
}

#[test]
fn types_without_methods_do_not_take_methods_from_other_types() {
    let (mut res, _) = module();
    let mut push = |name, methods: &[&'static str], getter: Option<&'static str>| {
        let ty = res.push_type_definition(TypeDefinition::new(None, name));
        for name in methods {
            res.push_method(ty, method(name));
        }
        if let Some(getter) = getter {
            let property = res.push_property(ty, Property::new(true, "Value", Parameter::value(ctype! { int })));
            res.set_property_getter(property, method(getter));
        }
    };
    push("First", &["A", "B"], None);
    push("Empty", &[], None);
    push("OnlyAccessors", &[], Some("get_Value"));
    push("Last", &["C"], None);
    push("EmptyAtTheEnd", &[], None);

    let bytes = assert_round_trips(&res);
    let lists: Vec<_> = tables(&bytes).type_def.iter().map(|t| t.method_list.0).collect();
    assert_eq!(lists, [1, 1, 3, 3, 4, 5]);
}

#[test]
fn constraints_and_attributes_follow_their_generic_parameters() {
    let (mut res, object) = module();
    let constructor = attribute_constructor(&mut res, object);
    let mut references = (0..4).map(|i| {
        res.push_type_reference(ExternalTypeReference::new(
            None,
            format!("Constraint{i}"),
            ResolutionScope::CurrentModule,
        ))
    });
    let constraints: [_; 4] = std::array::from_fn(|_| references.next().unwrap());
    drop(references);

    // Rows are sorted by owner, where the method in type 2 has a lower coded index than type 3.
    for (i, name) in ["First`1", "Second`1"].into_iter().enumerate() {
        fn parameter<T>(constraint: TypeRefIndex, constructor: MethodRefIndex, tag: u8) -> generic::Generic<'static, T>
        where
            BaseType<T>: Into<T>,
        {
            let mut parameter = generic::Generic::new("T");
            parameter.attributes.push(attribute(constructor, tag));
            parameter.type_constraints.push(generic::Constraint {
                attributes: vec![attribute(constructor, tag + 1)],
                custom_modifiers: vec![],
                constraint_type: named(constraint),
            });
            parameter
        }
        let tag = i as u8 * 4;
        let ty = res.push_type_definition(TypeDefinition::new(None, name));
        let on_type = parameter(constraints[i * 2], constructor, tag);
        res[ty].generic_parameters.push(on_type);
        let mut generic = method("Generic");
        generic.signature.calling_convention = CallingConvention::Generic(1);
        generic
            .generic_parameters
            .push(parameter(constraints[i * 2 + 1], constructor, tag + 2));
        res.push_method(ty, generic);
    }
    assert_round_trips(&res);
}

#[test]
fn interfaces_keep_their_order_and_attributes() {
    let (mut res, object) = module();
    let constructor = attribute_constructor(&mut res, object);
    let interfaces: Vec<_> = (0..3)
        .map(|i| {
            res.push_type_reference(ExternalTypeReference::new(
                None,
                format!("I{i}"),
                ResolutionScope::CurrentModule,
            ))
        })
        .collect();
    let ty = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    for (tag, i) in [2, 0, 1].into_iter().enumerate() {
        res[ty]
            .implements
            .push((vec![attribute(constructor, tag as u8)], TypeSource::from(interfaces[i])));
    }
    assert_round_trips(&res);
}

#[test]
fn constraints_keep_their_modifiers() {
    let (mut res, object) = module();
    let mut parameter = generic::Generic::new("T");
    parameter.type_constraints.push(generic::Constraint {
        attributes: vec![],
        // C# encodes `where T : unmanaged` like this.
        custom_modifiers: vec![CustomTypeModifier::Required(object.into())],
        constraint_type: BaseType::class(object).into(),
    });
    let ty = res.push_type_definition(TypeDefinition::new(None, "Subject`1"));
    res[ty].generic_parameters.push(parameter);
    assert_round_trips(&res);
}

#[test]
fn field_data_has_the_size_of_the_field_and_is_aligned() {
    let (mut res, object) = module();
    let mut block = TypeDefinition::new(None, "Block");
    block.set_extends(object);
    block.flags.layout = Layout::Sequential(Some(SequentialLayout {
        packing_size: 1,
        class_size: 5,
    }));
    let block = res.push_type_definition(block);
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    for (name, ty, size) in [
        ("Byte", ctype! { byte }, 1),
        ("Block", BaseType::valuetype(block).into(), 5),
        ("Long", ctype! { long }, 8),
        ("Double", ctype! { double }, 8),
    ] {
        let mut field = Field::static_member(Accessibility::Public, name, ty);
        field.initial_value = Some((1..=size).collect::<Vec<u8>>().into());
        res.push_field(owner, field);
    }
    let bytes = assert_round_trips(&res);
    for row in tables(&bytes).field_rva {
        assert_eq!(row.rva % 8, 0);
    }
}

#[test]
fn array_marshalling_descriptors_round_trip() {
    let (mut res, _) = module();
    let mut subject = method("Subject");
    let element_type = Some(NativeIntrinsic::Int32);
    for (element_type, length_parameter, additional_elements) in [
        (None, None, None),
        (element_type, None, None),
        (element_type, Some(1), None),
        (element_type, Some(0), Some(200)),
    ] {
        subject.signature.parameters.push(Parameter::value(ctype! { int[] }));
        subject
            .parameter_metadata
            .push(Some(ParameterMetadata::marshal(MarshalSpec::Array {
                element_type,
                length_parameter,
                additional_elements,
            })));
    }
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    res.push_method(owner, subject);
    assert_round_trips(&res);
}

/// Replaces the only occurrence of `from`, for values that a resolution cannot express.
#[track_caller]
fn patch(bytes: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
    let found: Vec<_> = (0..bytes.len()).filter(|&i| bytes[i..].starts_with(from)).collect();
    let [at] = found[..] else {
        panic!("{from:02x?} is at {found:?}");
    };
    [&bytes[..at], to, &bytes[at + from.len()..]].concat()
}

fn rewrite(bytes: &[u8]) -> Vec<u8> {
    Resolution::parse(bytes, ReadOptions::new())
        .unwrap()
        .write(WriteOptions::default())
        .unwrap()
}

#[test]
fn import_flags_survive_a_read_and_rewrite() {
    let (mut res, _) = module();
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    let scope = res.push_module_reference(ExternalModuleReference::new("native"));
    let mut subject = method("Subject");
    subject.body = None;
    let mut import = PInvoke::new(scope, "subject");
    import.no_mangle = true;
    import.supports_last_error = true;
    subject.pinvoke = Some(import);
    res.push_method(owner, subject);
    let bytes = res.write(WriteOptions::default()).unwrap();
    let row = tables(&bytes).impl_map[0];
    assert_eq!(row.mapping_flags, 0x0141);

    // MemberForwarded is method 1.
    let row = |flags: u16| [flags.to_le_bytes(), [3, 0]].concat();
    let mut lost = vec![];
    // BestFitMapping and ThrowOnUnmappableChar are each unset, enabled or disabled.
    for flags in [0x0141, 0x0151, 0x0161, 0x1141, 0x2141, 0x1151, 0x2161] {
        let found = tables(&rewrite(&patch(&bytes, &row(0x0141), &row(flags)))).impl_map[0].mapping_flags;
        if found != flags {
            lost.push(format!("{flags:#06x} became {found:#06x}"));
        }
    }
    assert!(lost.is_empty(), "{lost:?}");

    for flags in [0x0171, 0x3141] {
        let bytes = patch(&bytes, &row(0x0141), &row(flags));
        assert!(Resolution::parse(&bytes, ReadOptions::new()).is_err(), "{flags:#06x}");
    }
}

#[test]
fn generic_parameter_flags_survive_a_read_and_rewrite() {
    let (mut res, _) = module();
    let ty = res.push_type_definition(TypeDefinition::new(None, "Subject`1"));
    let mut parameter = generic::Generic::new("T");
    parameter.special_constraint.has_default_constructor = true;
    res[ty].generic_parameters.push(parameter);
    let bytes = res.write(WriteOptions::default()).unwrap();

    // Number is zero and Owner is type 2.
    let row = |flags: u16| [[0, 0], flags.to_le_bytes(), [4, 0]].concat();
    let mut lost = vec![];
    for flags in [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x34] {
        let found = tables(&rewrite(&patch(&bytes, &row(0x10), &row(flags)))).generic_param[0].flags;
        if found != flags {
            lost.push(format!("{flags:#06x} became {found:#06x}"));
        }
    }
    assert!(lost.is_empty(), "{lost:?}");
}

#[test]
fn packing_size_survives_a_read_and_rewrite() {
    let (mut res, _) = module();
    let mut ty = TypeDefinition::new(None, "Subject");
    ty.flags.layout = Layout::Sequential(Some(SequentialLayout {
        packing_size: 2,
        class_size: 0x1234,
    }));
    res.push_type_definition(ty);
    let sequential = res.write(WriteOptions::default()).unwrap();
    // The same row on a type with an explicit layout.
    let flags = tables(&sequential).type_def[1].flags;
    let explicit = patch(&sequential, &flags.to_le_bytes(), &(flags & !0x18 | 0x10).to_le_bytes());
    for bytes in [sequential, explicit] {
        let row = tables(&rewrite(&bytes)).class_layout[0];
        assert_eq!((row.packing_size, row.class_size), (2, 0x1234));
    }
}

#[test]
fn unknown_type_layouts_are_errors() {
    let (mut res, _) = module();
    let mut ty = TypeDefinition::new(None, "Subject");
    ty.flags.layout = Layout::Sequential(None);
    res.push_type_definition(ty);
    let bytes = res.write(WriteOptions::default()).unwrap();
    let flags = tables(&bytes).type_def[1].flags;
    let bytes = patch(&bytes, &flags.to_le_bytes(), &(flags | 0x18).to_le_bytes());
    let error = Resolution::parse(&bytes, ReadOptions::new()).unwrap_err();
    assert!(error.to_string().contains("type layout"), "{error}");
}

#[test]
fn metadata_streams_outside_the_section_are_errors() {
    let bytes = module().0.write(WriteOptions::default()).unwrap();
    for name in ["#~\0\0", "#Strings\0"] {
        let headers: Vec<_> = (0..bytes.len())
            .filter(|&i| bytes[i..].starts_with(name.as_bytes()))
            .collect();
        let [name_at] = headers[..] else { panic!("{headers:?}") };
        // The name follows the offset and the size.
        for (field, at) in [("offset", name_at - 8), ("size", name_at - 4)] {
            for value in [bytes.len() as u32, u32::MAX] {
                let mut bytes = bytes.clone();
                bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
                let failed = std::panic::catch_unwind(|| {
                    let dll = DLL::parse(&bytes).unwrap();
                    let stream = match name {
                        "#Strings\0" => dll.get_heap::<StringsReader>().is_err(),
                        _ => dll.get_logical_metadata().is_err(),
                    };
                    stream && dll.get_all_streams().is_err()
                });
                assert_eq!(failed.ok(), Some(true), "{name:?} {field} {value:#x}");
            }
        }
    }
}

#[test]
fn references_to_ref_fields_survive_a_read_and_rewrite() {
    let (mut res, object) = module();
    let parent = FieldReferenceParent::Type(named(object));
    res.push_field_reference(ExternalFieldReference::new(parent, ctype! { long[] }, "Subject".into()));
    let bytes = res.write(WriteOptions::default()).unwrap();
    // FIELD SZARRAY I8 becomes FIELD BYREF I8, after the length of the blob.
    let bytes = patch(&bytes, &[3, 0x06, 0x1D, 0x0A], &[3, 0x06, 0x10, 0x0A]);

    let signature = |bytes: &[u8]| {
        let dll = DLL::parse(bytes).unwrap();
        let blobs = dll.get_all_streams().unwrap().1;
        blobs.at_index(tables(bytes).member_ref[0].signature).unwrap().to_vec()
    };
    assert_eq!(signature(&rewrite(&bytes)), [0x06, 0x10, 0x0A]);
}

/// Runs `dotnet`, or returns `None` if it is not installed.
fn dotnet(dir: &Path, args: &[&str]) -> Option<Output> {
    let output = Command::new("dotnet").args(args).current_dir(dir).output().ok()?;
    Some(output)
}

#[track_caller]
fn stdout(output: Output) -> String {
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{}\n{text}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    text
}

/// Rewrites a compiled assembly and compares both the resolutions and the metadata tables.
#[track_caller]
fn assert_rewrites_unchanged(path: &Path, opts: WriteOptions) -> Vec<u8> {
    let bytes = std::fs::read(path).unwrap();
    let original = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    let rewritten = original.write(opts).unwrap();
    let parsed = Resolution::parse(&rewritten, ReadOptions::new()).unwrap();

    let mut found = differences(&original, &parsed);
    found.extend(row_differences(&bytes, &rewritten));
    assert!(found.is_empty(), "{}:\n{}", path.display(), found.join("\n"));
    rewritten
}

#[test]
fn compiled_program_does_the_same_after_an_unchanged_rewrite_when_dotnet_is_available() {
    let dir = tempfile::tempdir().unwrap();
    // `dotnet` without an SDK has no version to report.
    let Some(major) = dotnet(dir.path(), &["--version"]).and_then(|v| {
        String::from_utf8_lossy(&v.stdout)
            .split('.')
            .next()?
            .parse::<u32>()
            .ok()
    }) else {
        return;
    };
    // The program uses `allows ref struct`, which came with C# 13 and .NET 9.
    if major < 9 {
        return;
    }
    std::fs::write(
        dir.path().join("probe.csproj"),
        format!(
            r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net{major}.0</TargetFramework><LangVersion>13</LangVersion><Nullable>enable</Nullable><AllowUnsafeBlocks>true</AllowUnsafeBlocks><NuGetAudit>false</NuGetAudit><UseAppHost>false</UseAppHost></PropertyGroup></Project>"#
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("Program.cs"), include_str!("round-trip/Program.cs")).unwrap();
    let build = [
        "build",
        "probe.csproj",
        "--nologo",
        "--ignore-failed-sources",
        "-o",
        "out",
    ];
    stdout(dotnet(dir.path(), &build).unwrap());

    let run = || stdout(dotnet(dir.path(), &["out/probe.dll"]).unwrap());
    let expected = run();
    assert!(expected.starts_with("21 22 23\n"), "{expected}");

    let path = dir.path().join("out/probe.dll");
    let rewritten = assert_rewrites_unchanged(
        &path,
        WriteOptions {
            is_32_bit: false,
            is_executable: true,
        },
    );
    std::fs::write(&path, rewritten).unwrap();
    let actual = run();
    for (expected, actual) in expected.lines().zip(actual.lines()) {
        assert_eq!(expected, actual);
    }
    assert_eq!(expected.len(), actual.len());
}

#[test]
fn framework_assembly_rewrites_unchanged_when_dotnet_is_available() {
    // Lines look like `Microsoft.NETCore.App 10.0.16 [/usr/share/dotnet/shared/Microsoft.NETCore.App]`.
    let Some(runtimes) = dotnet(Path::new("."), &["--list-runtimes"]) else {
        return;
    };
    for line in String::from_utf8_lossy(&runtimes.stdout).lines() {
        let mut parts = line.splitn(3, ' ');
        let (Some("Microsoft.NETCore.App"), Some(version), Some(root)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let dir = PathBuf::from(root.trim_matches(['[', ']'])).join(version);
        for name in ["System.Linq.dll", "System.Runtime.InteropServices.dll"] {
            assert_rewrites_unchanged(&dir.join(name), WriteOptions::default());
        }
    }
}
