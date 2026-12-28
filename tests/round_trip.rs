//! Writing a resolution and reading it back, without a change in between.
use dotnetdll::prelude::*;

#[path = "round-trip/differences.rs"]
mod differences;
use differences::differences;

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
