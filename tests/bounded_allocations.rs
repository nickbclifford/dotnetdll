//! Counts in a file must not decide how much memory is allocated before the data is read.
use dotnetdll::binary::{
    il::Instruction,
    metadata::header::Header,
    signature::{
        encoded::Type,
        kinds::{LocalVarSig, MethodSpec, PropertySig},
    },
};
use scroll::ctx::TryFromCtx;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

/// Records the size of the largest allocation.
struct Largest(AtomicUsize);

#[global_allocator]
static LARGEST: Largest = Largest(AtomicUsize::new(0));

// SAFETY: every call is forwarded to the system allocator.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.0.fetch_max(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.0.fetch_max(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Tests in this file run in parallel and share the count, so every one of them has to stay below
/// the limit of the others.
fn largest_allocation() -> usize {
    LARGEST.0.load(Ordering::Relaxed)
}

fn switch(count: u32, targets: &[i32]) -> Vec<u8> {
    let targets: Vec<_> = targets.iter().flat_map(|t| t.to_le_bytes()).collect();
    [&[0x45], &count.to_le_bytes()[..], &targets].concat()
}

#[test]
fn switch_tables_are_limited_by_the_bytes_that_follow() {
    for targets in [&[][..], &[1], &[1, -2, 3]] {
        let code = switch(targets.len() as u32, targets);
        let (instruction, size) = Instruction::try_from_ctx(&code, ()).unwrap();
        assert_eq!(size, code.len());
        assert!(matches!(instruction, Instruction::Switch(t) if t == targets));
    }

    // 64 MiB, so that the test is harmless without the limit.
    for count in [3, 1 << 24] {
        let code = switch(count, &[1, 2]);
        assert!(Instruction::try_from_ctx(&code, ()).is_err());
    }
    let largest = largest_allocation();
    assert!(largest < 1 << 24, "allocated {largest} bytes at once");
}

#[test]
fn signature_lists_are_limited_by_the_bytes_that_follow() {
    // 2^21 as a compressed integer (II.23.2).
    const COUNT: [u8; 4] = [0xC0, 0x20, 0, 0];
    const INT32: u8 = 0x08;

    let property = [&[0x08][..], &COUNT, &[INT32, INT32]].concat();
    assert!(PropertySig::try_from_ctx(&property, ()).is_err());
    let locals = [&[0x07][..], &COUNT, &[INT32]].concat();
    assert!(LocalVarSig::try_from_ctx(&locals, ()).is_err());
    let instantiation = [&[0x0A][..], &COUNT, &[INT32]].concat();
    assert!(MethodSpec::try_from_ctx(&instantiation, ()).is_err());
    // GENERICINST CLASS, a TypeDef token and the arguments.
    let generic = [&[0x15, 0x12, 0x08][..], &COUNT, &[INT32]].concat();
    assert!(Type::try_from_ctx(&generic, ()).is_err());

    let largest = largest_allocation();
    assert!(largest < 1 << 24, "allocated {largest} bytes at once");
}

#[test]
fn metadata_tables_are_limited_by_the_bytes_that_follow() {
    const TYPE_DEF: u64 = 1 << 2;
    let stream = [
        &[0, 0, 0, 0, 2, 0, 0, 1][..],
        &TYPE_DEF.to_le_bytes(),
        &0_u64.to_le_bytes(),
        &(1_u32 << 21).to_le_bytes(),
        &[0; 64],
    ]
    .concat();
    assert!(Header::try_from_ctx(&stream, ()).is_err());

    let largest = largest_allocation();
    assert!(largest < 1 << 24, "allocated {largest} bytes at once");
}
