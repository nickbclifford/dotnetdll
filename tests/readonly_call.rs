//! `readonly.` on calls to the `Address` method of an array type (ECMA-335, III.2.3).
use dotnetdll::{
    binary::{
        cli::RVASize, heap::Reader, il::Instruction as BinaryInstruction, method::Header,
        signature::encoded::ArrayShape,
    },
    dll::DLLError,
    prelude::*,
    resolved::{
        ResolvedDebug,
        members::{BodyManagement, MethodReferenceParent},
        signature::ParameterType,
    },
};
use scroll::{Pread, Pwrite, ctx::TryFromCtx};
use scroll_buffer::DynamicBuffer;
use std::process::Command;

const CALL: u8 = 0x28;
const CALLI: u8 = 0x29;
const CALLVIRT: u8 = 0x6F;
const READONLY: [u8; 2] = [0xFE, 0x1E];
const TAIL: [u8; 2] = [0xFE, 0x14];

/// Two methods that load `a[0, 1]` by reference. The leading `nop`s leave room for tests to patch
/// in another prefix, and the branch checks that a prefixed call has one instruction index.
fn fixture() -> Vec<u8> {
    let mut res = Resolution::new(Module::new("readonly-call.dll"));
    res.assembly = Some(Assembly::new("readonly-call"));
    let core = res.push_assembly_reference(ExternalAssemblyReference::new("mscorlib"));
    let object = res.push_type_reference(type_ref! { System.Object in #core });
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    res[owner].set_extends(object);

    let array: MethodType = BaseType::Array(
        ctype! { string },
        ArrayShape {
            rank: 2,
            sizes: vec![],
            lower_bounds: vec![0, 0],
        },
    )
    .into();
    let int = || Parameter::value(BaseType::Int32.into());
    // The return type is the array's own type parameter, as compilers emit it.
    let address = res.push_method_reference(ExternalMethodReference::new(
        MethodReferenceParent::Type(array),
        "Address",
        MethodSignature::instance(
            ReturnType::new(ParameterType::Ref(MethodType::TypeGeneric(0))),
            vec![int(), int()],
        ),
    ));

    for (name, call) in [
        ("Call", Instruction::call_readonly(address)),
        ("CallVirtual", Instruction::call_virtual_readonly(address)),
    ] {
        let array: ParameterType<MethodType> = ParameterType::Value(
            BaseType::Array(
                ctype! { string },
                ArrayShape {
                    rank: 2,
                    sizes: vec![],
                    lower_bounds: vec![0, 0],
                },
            )
            .into(),
        );
        res.push_method(
            owner,
            Method::new(
                Accessibility::Public,
                MethodSignature::static_member(ReturnType::VOID, vec![Parameter::new(array)]),
                name,
                Some(body::Method::new(vec![
                    Instruction::Branch(6),
                    Instruction::LoadArgument(0),
                    Instruction::LoadConstantInt32(0),
                    Instruction::LoadConstantInt32(1),
                    Instruction::NoOperation,
                    Instruction::NoOperation,
                    call,
                    Instruction::Pop,
                    Instruction::Return,
                ])),
            ),
        );
    }
    res.write(WriteOptions::default()).unwrap()
}

fn method_index(res: &Resolution<'_>, name: &str) -> MethodIndex {
    res.enumerate_type_definitions()
        .flat_map(|(t, _)| res.enumerate_methods(t))
        .find(|(_, m)| m.name == name)
        .unwrap()
        .0
}

fn il_range(bytes: &[u8], name: &str) -> std::ops::Range<usize> {
    let dll = DLL::parse(bytes).unwrap();
    let (strings, _, _, _, logical) = dll.get_all_streams().unwrap();
    let row = logical
        .tables
        .method_def
        .iter()
        .find(|m| strings.at_index(m.name).unwrap() == name)
        .unwrap();
    let raw = dll.at_rva(&RVASize { rva: row.rva, size: 1 }).unwrap();
    let mut offset = raw.as_ptr().addr() - bytes.as_ptr().addr();
    let header: Header = bytes.gread(&mut offset).unwrap();
    let (Header::Tiny { size } | Header::Fat { size, .. }) = header;
    offset..offset + size
}

fn assert_resolved(bytes: &[u8]) {
    for lazy in [false, true] {
        let res = Resolution::parse(bytes, ReadOptions::new().with_lazy_method_bodies(lazy)).unwrap();
        let call = &res.method_body(method_index(&res, "Call")).unwrap().instructions;
        let call_virtual = &res.method_body(method_index(&res, "CallVirtual")).unwrap().instructions;
        for body in [call, call_virtual] {
            assert_eq!(body.len(), 9);
            assert_eq!(body[0], Instruction::Branch(6));
        }
        let (Instruction::CallReadonly(direct), Instruction::CallVirtualReadonly(through_object)) =
            (&call[6], &call_virtual[6])
        else {
            panic!("{:?} {:?}", call[6], call_virtual[6]);
        };
        assert_eq!(direct, through_object);
        assert!(call[6].show(&res).starts_with("CallReadonly("));
        assert!(call_virtual[6].show(&res).starts_with("CallVirtualReadonly("));
    }
}

#[test]
fn readonly_calls_roundtrip() {
    let bytes = fixture();
    assert_resolved(&bytes);
    for (name, opcode) in [("Call", CALL), ("CallVirtual", CALLVIRT)] {
        let code = &bytes[il_range(&bytes, name)];
        assert_eq!(code[7..10], [READONLY[0], READONLY[1], opcode]);
    }

    let res = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    assert_resolved(&res.write(WriteOptions::default()).unwrap());
}

#[test]
fn binary_readonly_calls_roundtrip() {
    let token = [1, 0, 0, 0x0A];
    for opcode in [CALL, CALLVIRT] {
        let code = [&READONLY[..], &[opcode], &token].concat();
        let (instruction, length) = BinaryInstruction::try_from_ctx(&code, ()).unwrap();
        match (opcode, &instruction) {
            (CALL, BinaryInstruction::ReadonlyCall(_)) | (CALLVIRT, BinaryInstruction::ReadonlyCallvirt(_)) => {}
            other => panic!("{other:?}"),
        }
        assert_eq!((length, instruction.bytesize()), (7, 7));
        let mut output = DynamicBuffer::new();
        output.pwrite(instruction, 0).unwrap();
        assert_eq!(output.get(), &code[..]);
    }
}

#[test]
fn readonly_with_another_prefix_or_target_is_an_error() {
    let token = [1, 0, 0, 0x0A];
    let constrained = [&[0xFE, 0x16][..], &token].concat();
    let no_null_check = [0xFE, 0x19, 0x04];
    let combinations: [&[&[u8]]; 9] = [
        &[&TAIL, &READONLY, &[CALL], &token],
        &[&READONLY, &TAIL, &[CALL], &token],
        &[&constrained, &READONLY, &[CALLVIRT], &token],
        &[&READONLY, &constrained, &[CALLVIRT], &token],
        &[&no_null_check, &READONLY, &[CALLVIRT], &token],
        &[&READONLY, &no_null_check, &[CALLVIRT], &token],
        &[&READONLY, &READONLY, &[CALL], &token],
        &[&READONLY, &[CALLI], &token],
        &[&READONLY, &[0x00]],
    ];
    for parts in combinations {
        let code = parts.concat();
        let result = BinaryInstruction::try_from_ctx(&code, ());
        assert!(
            matches!(&result, Err(scroll::Error::Custom(m)) if m.starts_with("bad suffix instruction")),
            "{code:02X?}: {result:?}"
        );
    }
}

#[test]
fn unsupported_readonly_combination_fails_only_the_body() {
    let original = fixture();
    let il = il_range(&original, "Call");

    let mut tail = original.clone();
    tail[il.start + 5..il.start + 7].copy_from_slice(&TAIL);
    let mut calli = original.clone();
    calli[il.start + 9] = CALLI;

    for bytes in [tail, calli] {
        let error = Resolution::parse(&bytes, ReadOptions::new()).unwrap_err();
        assert!(matches!(error, DLLError::Decode(_)), "{error:?}");

        let res = Resolution::parse(&bytes, ReadOptions::new().with_lazy_method_bodies(true)).unwrap();
        let error = res.method_body(method_index(&res, "Call")).unwrap_err();
        assert!(matches!(error, DLLError::Decode(_)), "{error:?}");
        assert!(res.method_body(method_index(&res, "CallVirtual")).is_ok());
    }
}

/// Compiles C# that takes element addresses in generic code, then runs both the compiler's output
/// and the assembly this crate writes back from it.
#[test]
fn compiler_output_decodes_and_executes_after_a_rewrite_when_dotnet_is_available() {
    let Ok(version) = Command::new("dotnet").arg("--version").output() else {
        return;
    };
    let version = String::from_utf8_lossy(&version.stdout).into_owned();
    // `dotnet` without an SDK has no version to report.
    let Some(major) = version.split('.').next().and_then(|v| v.parse::<u32>().ok()) else {
        return;
    };

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("probe.csproj"),
        format!(
            r#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net{major}.0</TargetFramework><NuGetAudit>false</NuGetAudit><UseAppHost>false</UseAppHost></PropertyGroup></Project>"#
        ),
    )
    .unwrap();
    // An object[,] parameter holding a string[,] fails the type check that `readonly.` removes.
    std::fs::write(
        dir.path().join("probe.cs"),
        r#"
public static class Probe
{
    static string S<T>(T[,] a) => a[0, 1].ToString();
    static string Read<T>(in T value) => value.ToString();
    static string In<T>(T[,] a) => Read(in a[0, 1]);
    static string Vector<T>(T[] a) => a[1].ToString();

    public static void Main()
    {
        System.Console.Write(S(new[,] { { 1, 2 } }));
        System.Console.Write(S<object>(new string[,] { { "a", "b" } }));
        System.Console.Write(In<object>(new string[,] { { "c", "d" } }));
        System.Console.Write(Vector<object>(new[] { "e", "f" }));
    }
}
"#,
    )
    .unwrap();
    let build = Command::new("dotnet")
        .args([
            "build",
            "probe.csproj",
            "--nologo",
            "--ignore-failed-sources",
            "-o",
            "out",
        ])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&build.stdout),
        String::from_utf8_lossy(&build.stderr)
    );

    let run = |path: &std::path::Path| {
        let output = Command::new("dotnet").arg(path).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "2bdf");
    };
    let path = dir.path().join("out/probe.dll");
    run(&path);

    let assert_decoded = |res: &Resolution<'_>| {
        for name in ["S", "In"] {
            let instructions = &res.method_body(method_index(res, name)).unwrap().instructions;
            let source = instructions
                .iter()
                .find_map(|i| match i {
                    Instruction::CallReadonly(source) => Some(source),
                    _ => None,
                })
                .unwrap_or_else(|| panic!("no readonly. call in {name}: {instructions:?}"));
            let MethodSource::User(UserMethod::Reference(method)) = source else {
                panic!("{source:?}");
            };
            assert_eq!(res[*method].name, "Address");
        }
        assert!(
            res.method_body(method_index(res, "Vector"))
                .unwrap()
                .instructions
                .iter()
                .any(|i| matches!(i, Instruction::LoadElementAddressReadonly(_)))
        );
    };
    let bytes = std::fs::read(&path).unwrap();
    for lazy in [false, true] {
        assert_decoded(&Resolution::parse(&bytes, ReadOptions::new().with_lazy_method_bodies(lazy)).unwrap());
    }

    let mut res = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    // The reader reports managed methods as `Unmanaged`, which the writer then emits as the
    // unmanaged flag. State the intended value so that the rewritten methods can run.
    let methods: Vec<_> = res
        .enumerate_type_definitions()
        .flat_map(|(t, _)| res.enumerate_methods(t))
        .map(|(index, _)| index)
        .collect();
    for index in methods {
        res[index].body_management = BodyManagement::Managed;
    }
    let rewritten = res
        .write(WriteOptions {
            is_32_bit: false,
            is_executable: true,
        })
        .unwrap();
    assert_decoded(&Resolution::parse(&rewritten, ReadOptions::new()).unwrap());
    std::fs::write(&path, rewritten).unwrap();
    run(&path);
}
