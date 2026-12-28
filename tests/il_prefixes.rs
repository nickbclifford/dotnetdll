//! Runs of instruction prefixes (ECMA-335, III.2).
use dotnetdll::binary::il::Instruction;
use scroll::ctx::TryFromCtx;

const TOKEN: [u8; 4] = [1, 0, 0, 0x0A];
const CALLVIRT: u8 = 0x6F;
const LDOBJ: u8 = 0x71;

const UNALIGNED: &[u8] = &[0xFE, 0x12, 1];
const VOLATILE: &[u8] = &[0xFE, 0x13];
const TAIL: &[u8] = &[0xFE, 0x14];
const CONSTRAINED: &[u8] = &[0xFE, 0x16, 1, 0, 0, 0x01];
const NO: &[u8] = &[0xFE, 0x19, 0x04];
const READONLY: &[u8] = &[0xFE, 0x1E];
const PREFIXES: [&[u8]; 6] = [UNALIGNED, VOLATILE, TAIL, CONSTRAINED, NO, READONLY];

fn decode(prefixes: &[&[u8]], opcode: u8) -> Result<(Instruction, usize), scroll::Error> {
    let code = [&prefixes.concat()[..], &[opcode], &TOKEN].concat();
    Instruction::try_from_ctx(&code, ())
}

fn assert_error(result: Result<(Instruction, usize), scroll::Error>, start: &str) {
    assert!(
        matches!(&result, Err(scroll::Error::Custom(m)) if m.starts_with(start)),
        "{result:?}"
    );
}

#[test]
fn a_long_run_of_prefixes_is_an_error() {
    for prefix in PREFIXES {
        let code = prefix.repeat(if cfg!(miri) { 100 } else { 500_000 });
        assert_error(Instruction::try_from_ctx(&code, ()), "more than 6 prefixes");
    }
}

#[test]
fn the_limit_is_one_of_each_prefix() {
    // No instruction accepts all six, but the run is short enough to reach the instruction.
    assert_error(decode(&PREFIXES, CALLVIRT), "bad suffix instruction");
    assert_error(
        decode(&[&PREFIXES[..], &[TAIL]].concat(), CALLVIRT),
        "more than 6 prefixes",
    );
}

#[test]
fn a_repeated_prefix_is_an_error() {
    for (prefix, opcode) in [
        (UNALIGNED, LDOBJ),
        (VOLATILE, LDOBJ),
        (TAIL, CALLVIRT),
        (CONSTRAINED, CALLVIRT),
        (NO, CALLVIRT),
        (READONLY, CALLVIRT),
    ] {
        assert!(decode(&[prefix], opcode).is_ok(), "{prefix:02X?}");
        assert_error(decode(&[prefix, prefix], opcode), "bad suffix instruction");
    }
    assert_error(decode(&[TAIL, CONSTRAINED, TAIL], CALLVIRT), "bad suffix instruction");
    assert_error(
        decode(&[VOLATILE, UNALIGNED, VOLATILE], LDOBJ),
        "bad suffix instruction",
    );
}

#[test]
fn pairs_combine_in_either_order() {
    for (prefixes, opcode) in [([TAIL, CONSTRAINED], CALLVIRT), ([VOLATILE, UNALIGNED], LDOBJ)] {
        let [a, b] = prefixes;
        let length = a.len() + b.len() + 1 + TOKEN.len();
        let (first, second) = (decode(&[a, b], opcode).unwrap(), decode(&[b, a], opcode).unwrap());
        assert_eq!((first.1, second.1), (length, length));
        match (first.0, second.0) {
            (Instruction::TailConstrainedCallvirt(..), Instruction::ConstrainedTailCallvirt(..))
            | (Instruction::VolatileUnalignedLdobj(..), Instruction::UnalignedVolatileLdobj(..)) => {}
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_truncated_run_is_an_error() {
    for prefix in PREFIXES {
        assert!(Instruction::try_from_ctx(prefix, ()).is_err());
        assert!(Instruction::try_from_ctx(&prefix.repeat(2), ()).is_err());
    }
}
