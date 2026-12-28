//! A structural comparison of two resolved assemblies, by the debug output of every item.
use dotnetdll::prelude::*;
use std::fmt::Debug;

/// Describes every difference between the public contents of two resolutions, except
/// `body::Method::decoded_offsets`: the writer chooses its own encodings, so byte offsets can move.
pub fn differences(expected: &Resolution<'_>, actual: &Resolution<'_>) -> Vec<String> {
    let mut found = Differences(vec![]);
    found.value("assembly", &expected.assembly, &actual.assembly);
    found.value("entry point", &expected.entry_point, &actual.entry_point);
    found.value("module", &expected.module, &actual.module);
    found.each("file", &expected.files, &actual.files);
    found.each(
        "module reference",
        &expected.module_references,
        &actual.module_references,
    );
    found.each(
        "assembly reference",
        &expected.assembly_references,
        &actual.assembly_references,
    );
    found.each("type reference", &expected.type_references, &actual.type_references);
    found.each("exported type", &expected.exported_types, &actual.exported_types);
    found.each("resource", &expected.manifest_resources, &actual.manifest_resources);
    found.each(
        "method reference",
        &expected.method_references,
        &actual.method_references,
    );
    found.each("field reference", &expected.field_references, &actual.field_references);

    found.count("type", expected.type_definitions.len(), actual.type_definitions.len());
    for (i, (left, right)) in expected
        .type_definitions
        .iter()
        .zip(&actual.type_definitions)
        .enumerate()
    {
        let at = format!("type {i} {}", left.nested_type_name(expected));
        // Members are compared one at a time to name the member that differs.
        found.each(&format!("{at} field"), &left.fields, &right.fields);
        found.methods(&format!("{at} method"), left.methods.iter(), right.methods.iter());
        found.count(&format!("{at} property"), left.properties.len(), right.properties.len());
        for (left, right) in left.properties.iter().zip(&right.properties) {
            let at = format!("{at} property {}", left.name);
            fn accessors<'a, 'b>(p: &'b Property<'a>) -> impl Iterator<Item = &'b Method<'a>> {
                p.getter.iter().chain(&p.setter).chain(&p.other)
            }
            found.methods(&format!("{at} accessor"), accessors(left), accessors(right));
            found.value(
                &at,
                &without_property_accessors(left),
                &without_property_accessors(right),
            );
        }
        found.count(&format!("{at} event"), left.events.len(), right.events.len());
        for (left, right) in left.events.iter().zip(&right.events) {
            let at = format!("{at} event {}", left.name);
            fn accessors<'a, 'b>(e: &'b Event<'a>) -> impl Iterator<Item = &'b Method<'a>> {
                [&e.add_listener, &e.remove_listener]
                    .into_iter()
                    .chain(&e.raise_event)
                    .chain(&e.other)
            }
            found.methods(&format!("{at} accessor"), accessors(left), accessors(right));
            found.value(
                &at,
                &(
                    &left.attributes,
                    &left.name,
                    &left.delegate_type,
                    left.raise_event.is_some(),
                ),
                &(
                    &right.attributes,
                    &right.name,
                    &right.delegate_type,
                    right.raise_event.is_some(),
                ),
            );
            found.value(
                &at,
                &(left.special_name, left.runtime_special_name),
                &(right.special_name, right.runtime_special_name),
            );
        }
        found.value(&at, &without_members(left), &without_members(right));
    }
    found.0
}

fn without_members<'a>(t: &TypeDefinition<'a>) -> TypeDefinition<'a> {
    TypeDefinition {
        fields: vec![],
        properties: vec![],
        methods: vec![],
        events: vec![],
        ..t.clone()
    }
}

fn without_property_accessors<'a>(p: &Property<'a>) -> (bool, bool, Property<'a>) {
    let (getter, setter) = (p.getter.is_some(), p.setter.is_some());
    let rest = Property {
        getter: None,
        setter: None,
        other: vec![],
        ..p.clone()
    };
    (getter, setter, rest)
}

struct Differences(Vec<String>);

impl Differences {
    fn count(&mut self, at: &str, expected: usize, actual: usize) {
        if expected != actual {
            self.0.push(format!("{at} count: {expected} became {actual}"));
        }
    }

    fn value(&mut self, at: &str, expected: &impl Debug, actual: &impl Debug) {
        if format!("{expected:?}") == format!("{actual:?}") {
            return;
        }
        let (expected, actual) = (format!("{expected:#?}"), format!("{actual:#?}"));
        // The first few lines that differ are enough to see which field changed.
        let lines: Vec<_> = expected
            .lines()
            .zip(actual.lines())
            .filter(|(l, r)| l != r)
            .map(|(l, r)| format!("`{}` became `{}`", l.trim(), r.trim()))
            .take(3)
            .collect();
        let lengths = (expected.lines().count(), actual.lines().count());
        let lengths = if lengths.0 == lengths.1 {
            String::new()
        } else {
            format!(" (lines: {lengths:?})")
        };
        self.0.push(format!("{at}: {}{lengths}", lines.join("; ")));
    }

    fn each<T: Debug>(&mut self, at: &str, expected: &[T], actual: &[T]) {
        self.count(at, expected.len(), actual.len());
        for (i, (left, right)) in expected.iter().zip(actual).enumerate() {
            self.value(&format!("{at} {i}"), left, right);
        }
    }

    fn methods<'a: 'b, 'b>(
        &mut self,
        at: &str,
        expected: impl Iterator<Item = &'b Method<'a>>,
        actual: impl Iterator<Item = &'b Method<'a>>,
    ) {
        fn without_offsets<'a>(m: &Method<'a>) -> Method<'a> {
            let mut m = m.clone();
            if let Some(body) = &mut m.body {
                body.decoded_offsets = None;
            }
            m
        }
        let (expected, actual): (Vec<_>, Vec<_>) = (expected.collect(), actual.collect());
        self.count(at, expected.len(), actual.len());
        for (left, right) in expected.into_iter().zip(actual) {
            self.value(
                &format!("{at} {}", left.name),
                &without_offsets(left),
                &without_offsets(right),
            );
        }
    }
}
