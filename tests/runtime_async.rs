use dotnetdll::{binary::heap::Reader, prelude::*};

fn fixture() -> Vec<u8> {
    let mut res = Resolution::new(Module::new("runtime-async.dll"));
    res.assembly = Some(Assembly::new("runtime-async"));
    let core = res.push_assembly_reference(ExternalAssemblyReference::new("System.Runtime"));
    let object = res.push_type_reference(type_ref! { System.Object in #core });
    let subject = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    res[subject].set_extends(object);

    for (name, runtime_async) in [("Plain", false), ("Async", true)] {
        let mut method = Method::new(
            Accessibility::Public,
            msig! { static int () },
            name,
            Some(body::Method::new(vec![
                Instruction::LoadConstantInt32(42),
                Instruction::Return,
            ])),
        );
        method.runtime_async = runtime_async;
        res.push_method(subject, method);
    }

    res.write(WriteOptions {
        is_32_bit: false,
        is_executable: false,
    })
    .unwrap()
}

fn impl_flags(bytes: &[u8], name: &str) -> u16 {
    let dll = DLL::parse(bytes).unwrap();
    let (strings, _, _, _, logical) = dll.get_all_streams().unwrap();
    logical
        .tables
        .method_def
        .iter()
        .find(|m| strings.at_index(m.name).unwrap() == name)
        .unwrap()
        .impl_flags
}

fn runtime_async(res: &Resolution<'_>, name: &str) -> bool {
    res.enumerate_type_definitions()
        .flat_map(|(t, _)| res.enumerate_methods(t))
        .find(|(_, m)| m.name == name)
        .unwrap()
        .1
        .runtime_async
}

#[test]
fn new_methods_are_not_runtime_async() {
    let method = Method::new(Accessibility::Public, msig! { static void () }, "M", None);
    assert!(!method.runtime_async);
}

#[test]
fn writes_and_reads_the_async_impl_flag() {
    let bytes = fixture();
    assert_eq!(impl_flags(&bytes, "Async") & 0x2000, 0x2000);
    assert_eq!(impl_flags(&bytes, "Plain") & 0x2000, 0);

    for lazy in [false, true] {
        let res = Resolution::parse(&bytes, ReadOptions::new().with_lazy_method_bodies(lazy)).unwrap();
        assert!(runtime_async(&res, "Async"));
        assert!(!runtime_async(&res, "Plain"));
    }
}

#[test]
fn the_flag_survives_a_read_and_rewrite() {
    let bytes = fixture();
    let parsed = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    let rewritten = parsed
        .write(WriteOptions {
            is_32_bit: false,
            is_executable: false,
        })
        .unwrap();
    assert_eq!(impl_flags(&rewritten, "Async") & 0x2000, 0x2000);
    assert_eq!(impl_flags(&rewritten, "Plain") & 0x2000, 0);
}
