//! `MethodImplAttributes` (ECMA-335, II.23.1.11) in both directions.
use dotnetdll::{
    binary::heap::Reader,
    prelude::*,
    resolved::members::{BodyFormat, BodyManagement},
};
use std::{path::Path, process::Command};

const UNMANAGED: u16 = 0x0004;

fn raw_impl_flags(bytes: &[u8]) -> Vec<(String, u16)> {
    let dll = DLL::parse(bytes).unwrap();
    let (strings, _, _, _, logical) = dll.get_all_streams().unwrap();
    logical
        .tables
        .method_def
        .iter()
        .map(|m| (strings.at_index(m.name).unwrap().to_string(), m.impl_flags))
        .collect()
}

#[test]
fn body_management_matches_the_raw_flag() {
    let mut res = Resolution::new(Module::new("impl-flags.dll"));
    res.assembly = Some(Assembly::new("impl-flags"));
    let owner = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    let cases = [
        ("Managed", BodyManagement::Managed, 0),
        ("Unmanaged", BodyManagement::Unmanaged, UNMANAGED),
    ];
    for (name, management, _) in cases {
        let mut method = Method::new(Accessibility::Public, msig! { static void () }, name, None);
        method.body_format = BodyFormat::Runtime;
        method.body_management = management;
        res.push_method(owner, method);
    }

    let expected: Vec<_> = cases
        .iter()
        .map(|(name, _, flag)| (name.to_string(), 0x0003 | flag))
        .collect();
    let bytes = res.write(WriteOptions::default()).unwrap();
    assert_eq!(raw_impl_flags(&bytes), expected);

    let parsed = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    let [managed, unmanaged] = &parsed[owner].methods[..] else {
        panic!("{:?}", parsed[owner].methods);
    };
    assert!(matches!(managed.body_management, BodyManagement::Managed));
    assert!(matches!(unmanaged.body_management, BodyManagement::Unmanaged));

    let rewritten = parsed.write(WriteOptions::default()).unwrap();
    assert_eq!(raw_impl_flags(&rewritten), expected);
}

/// Reads a compiled program and writes it back without touching the `Resolution`.
#[test]
fn compiled_assembly_executes_after_an_unchanged_rewrite_when_dotnet_is_available() {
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
    // The runtime implements the delegate's methods; everything else has an IL body. A lambda or a
    // static method group would add a nested type, whose enclosing type the writer gets wrong.
    std::fs::write(
        dir.path().join("probe.cs"),
        r#"
public delegate int Operation(int value);

public class Counter
{
    public int Total { get; private set; }
    public void Add(int value) => Total += value;
    public int Double(int value) => value * 2;
}

public static class Probe
{
    static int Apply(Operation operation, int value) => operation(value);

    public static void Main()
    {
        var counter = new Counter();
        try
        {
            counter.Add(Apply(counter.Double, 20));
            throw new System.InvalidOperationException("caught");
        }
        catch (System.InvalidOperationException e)
        {
            counter.Add(2);
            System.Console.Write(e.Message + " " + counter.Total);
        }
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

    let run = |path: &Path| {
        let output = Command::new("dotnet").arg(path).output().unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(String::from_utf8_lossy(&output.stdout), "caught 42");
    };
    let path = dir.path().join("out/probe.dll");
    run(&path);

    let bytes = std::fs::read(&path).unwrap();
    let rewritten = Resolution::parse(&bytes, ReadOptions::new())
        .unwrap()
        .write(WriteOptions {
            is_32_bit: false,
            is_executable: true,
        })
        .unwrap();
    std::fs::write(&path, &rewritten).unwrap();
    run(&path);
    assert!(
        raw_impl_flags(&rewritten)
            .iter()
            .all(|(_, flags)| flags & UNMANAGED == 0)
    );
}
