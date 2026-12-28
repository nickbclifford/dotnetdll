//! Byte offsets kept from decoding a method body.
use dotnetdll::{
    binary::{cli::RVASize, il::Instruction as BinaryInstruction, method::SectionKind},
    prelude::*,
    resolved::body::{DataSection, Exception, ExceptionKind},
};

fn write(method: body::Method) -> Vec<u8> {
    let mut res = Resolution::new(Module::new("offsets.dll"));
    res.assembly = Some(Assembly::new("offsets"));
    let subject = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    res.push_method(
        subject,
        Method::new(Accessibility::Public, msig! { static void () }, "Probe", Some(method)),
    );
    res.write(WriteOptions::default()).unwrap()
}

fn only_method(res: &Resolution<'_>) -> MethodIndex {
    res.enumerate_type_definitions()
        .flat_map(|(t, _)| res.enumerate_methods(t))
        .next()
        .unwrap()
        .0
}

/// Runs `check` on the body decoded eagerly and on demand.
fn with_decoded(bytes: &[u8], check: impl Fn(&body::Method)) {
    for lazy in [false, true] {
        let res = Resolution::parse(bytes, ReadOptions::new().with_lazy_method_bodies(lazy)).unwrap();
        check(res.method_body(only_method(&res)).unwrap());
    }
}

/// Every branch width, a switch, prefixed instructions, and handlers in the middle and at the end.
fn image_with_every_layout_feature() -> Vec<u8> {
    let mut res = Resolution::new(Module::new("offsets.dll"));
    res.assembly = Some(Assembly::new("offsets"));
    let core = res.push_assembly_reference(ExternalAssemblyReference::new("mscorlib"));
    let object = res.push_type_reference(type_ref! { System.Object in #core });
    let object_type: MethodType = BaseType::class(object).into();
    let to_string = res.push_method_reference(method_ref! { string #object_type::ToString() });
    let subject = res.push_type_definition(TypeDefinition::new(None, "Subject"));
    let field = res.push_field(
        subject,
        Field::static_member(Accessibility::Public, "Value", ctype! { int }),
    );

    let mut instructions = vec![
        Instruction::LoadArgument(0),
        Instruction::Switch(vec![3, 151]),
        Instruction::Branch(151),
        Instruction::BranchTruthy(4),
        Instruction::LoadStaticField {
            volatile: true,
            param0: field.into(),
        },
        Instruction::Pop,
        Instruction::CallVirtualConstrained(BaseType::Int32.into(), to_string.into()),
        Instruction::Pop,
        Instruction::Leave(151),
    ];
    instructions.resize(149, Instruction::NoOperation);
    instructions.extend([Instruction::Pop, Instruction::Leave(151), Instruction::Return]);
    let mut method = body::Method::new(instructions);
    method.data_sections.push(DataSection::ExceptionHandlers(vec![
        Exception {
            kind: ExceptionKind::Filter { offset: 5 },
            try_offset: 4,
            try_length: 145,
            handler_offset: 149,
            handler_length: 2,
        },
        Exception {
            kind: ExceptionKind::Finally,
            try_offset: 0,
            try_length: 4,
            handler_offset: 151,
            handler_length: 1,
        },
    ]));
    res.push_method(
        subject,
        Method::new(
            Accessibility::Public,
            msig! { static void (int) },
            "Probe",
            Some(method),
        ),
    );
    res.write(WriteOptions::default()).unwrap()
}

#[test]
fn decoded_offsets_match_the_image() {
    let bytes = image_with_every_layout_feature();
    let dll = DLL::parse(&bytes).unwrap();
    let (_, _, _, _, logical) = dll.get_all_streams().unwrap();
    let raw = dll.get_method(&logical.tables.method_def[0]).unwrap();
    // The layout below depends on these encodings.
    assert!(matches!(raw.body[2], BinaryInstruction::Br(_)));
    assert!(matches!(raw.body[3], BinaryInstruction::BrtrueS(_)));
    assert!(matches!(raw.body[8], BinaryInstruction::Leave(_)));
    assert!(matches!(raw.body[150], BinaryInstruction::LeaveS(_)));

    with_decoded(&bytes, |method| {
        let offsets = method.decoded_offsets.as_ref().unwrap();
        let mut expected = vec![0, 1, 14, 19, 21, 28, 29, 40, 41];
        expected.extend(46..186);
        expected.extend([186, 187, 189]);
        assert_eq!(offsets.as_slice(), expected);
        assert_eq!(offsets.code_size(), 190);
        assert_eq!(offsets.as_slice().len(), method.instructions.len());

        for (index, &offset) in expected.iter().enumerate() {
            assert_eq!(offsets.get(index), Some(offset));
            assert_eq!(offsets.index_at(offset), Some(index));
        }
        assert_eq!(offsets.get(152), None);
        // Inside the switch, the opcodes after `volatile.` and `constrained.`, and the end.
        for offset in [2, 23, 35, 190] {
            assert_eq!(offsets.index_at(offset), None);
        }

        let SectionKind::Exceptions(raw_clauses) = &raw.data_sections[0].section else {
            panic!()
        };
        let DataSection::ExceptionHandlers(clauses) = &method.data_sections[0] else {
            panic!()
        };
        let end = |index| offsets.get(index).unwrap_or(offsets.code_size()) as u32;
        for (raw, clause) in raw_clauses.iter().zip(clauses) {
            assert_eq!(end(clause.try_offset), raw.try_offset);
            assert_eq!(
                end(clause.try_offset + clause.try_length),
                raw.try_offset + raw.try_length
            );
            assert_eq!(end(clause.handler_offset), raw.handler_offset);
            assert_eq!(
                end(clause.handler_offset + clause.handler_length),
                raw.handler_offset + raw.handler_length
            );
            if let ExceptionKind::Filter { offset } = clause.kind {
                assert_eq!(end(offset), raw.class_token_or_filter);
            }
        }
    });
}

#[test]
fn only_decoded_bodies_have_offsets() {
    assert_eq!(body::Method::new(asm! { Return; }).decoded_offsets, None);
    assert_eq!(
        body::Method::with_locals(vec![], asm! { Return; }).decoded_offsets,
        None
    );
    assert_eq!(body::Method::default().decoded_offsets, None);

    // An empty body still reports that it was decoded.
    with_decoded(&write(body::Method::new(vec![])), |method| {
        let offsets = method.decoded_offsets.as_ref().unwrap();
        assert!(offsets.as_slice().is_empty());
        assert_eq!(offsets.code_size(), 0);
    });
}

#[test]
fn writer_lays_out_its_own_offsets() {
    let mut bytes = write(body::Method::new(vec![
        Instruction::LoadConstantInt32(0x0102_0304),
        Instruction::NoOperation,
        Instruction::Return,
    ]));
    // Replace the first instruction with a long branch to the next one, an encoding that this
    // crate's writer does not choose.
    let dll = DLL::parse(&bytes).unwrap();
    let (_, _, _, _, logical) = dll.get_all_streams().unwrap();
    let rva = logical.tables.method_def[0].rva;
    let raw = dll.at_rva(&RVASize { rva, size: 1 }).unwrap();
    let il = raw.as_ptr().addr() - bytes.as_ptr().addr() + 1;
    assert_eq!(bytes[il..il + 5], [0x20, 4, 3, 2, 1]);
    bytes[il..il + 5].copy_from_slice(&[0x38, 0, 0, 0, 0]);

    let mut res = Resolution::parse(&bytes, ReadOptions::new()).unwrap();
    let index = only_method(&res);
    let offsets = |res: &Resolution<'_>| {
        let decoded = res.method_body(index).unwrap().decoded_offsets.as_ref().unwrap();
        decoded.as_slice().to_vec()
    };
    assert_eq!(offsets(&res), [0, 5, 6]);

    let unedited = res.write(WriteOptions::default()).unwrap();
    assert_eq!(
        offsets(&Resolution::parse(&unedited, ReadOptions::new()).unwrap()),
        [0, 2, 3]
    );

    // Stale offsets left on an edited body do not affect the output.
    let method = res[index].body.as_mut().unwrap();
    method.instructions.insert(1, Instruction::NoOperation);
    let stale = res.write(WriteOptions::default()).unwrap();
    res[index].body.as_mut().unwrap().decoded_offsets = None;
    let cleared = res.write(WriteOptions::default()).unwrap();
    for edited in [stale, cleared] {
        assert_eq!(
            offsets(&Resolution::parse(&edited, ReadOptions::new()).unwrap()),
            [0, 2, 3, 4]
        );
    }
}
