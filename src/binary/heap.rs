use super::{metadata::index, signature::compressed};
use crate::{
    dll::{DLLError, ParseError},
    utils::hash,
};
use scroll::{Error as ScrollError, Pread, Pwrite, ctx::StrCtx};
use std::collections::HashMap;

/// Keeps [`Reader`] and [`Writer`] limited to the four ECMA-335 heaps defined in this module.
///
/// ```compile_fail,E0277
/// struct CustomHeap;
///
/// impl dotnetdll::binary::heap::Writer for CustomHeap {
///     type Index = usize;
///     type Value = str;
///
///     fn new() -> Self {
///         CustomHeap
///     }
///     fn write(&mut self, _: &str) -> Result<usize, dotnetdll::dll::DLLError> {
///         Ok(0)
///     }
///     fn into_vec(self) -> Vec<u8> {
///         vec![]
///     }
/// }
/// ```
mod sealed {
    pub trait Sealed {}
}

/// Read-side abstraction over one metadata heap stream.
///
/// Implementations decode values from one of the standard heap streams (`#Strings`, `#Blob`,
/// `#GUID`, or `#US`) using that heap's index type and binary format.
///
/// See ECMA-335, II.24.2.3, II.24.2.4, and II.24.2.5.
///
/// This trait is sealed: the metadata heaps are fixed by the standard, so only the readers in this
/// module implement it.
pub trait Reader<'a>: sealed::Sealed {
    /// Heap index type used by this reader.
    type Index;
    /// Value returned for an index lookup.
    type Value;

    /// Metadata stream name for this heap (for example, `"#Blob"`).
    const NAME: &'static str;

    /// Creates a heap reader over the raw stream bytes.
    fn new(bytes: &'a [u8]) -> Self;

    /// Reads and decodes the value stored at `idx`.
    ///
    /// # Errors
    ///
    /// Returns an error when `idx` points past the heap bounds or when the
    /// bytes at that position cannot be decoded as a value for this heap.
    fn at_index(&self, idx: Self::Index) -> std::result::Result<Self::Value, DLLError>;
}

macro_rules! heap_reader {
    ($(#[$meta:meta])* $name:ident, $heap:literal, $index:ty, $value:ty, |$s:ident, $val:ident| $e:expr) => {
        $(#[$meta])*
        #[derive(Copy, Clone)]
        pub struct $name<'a> {
            bytes: &'a [u8],
        }

        impl sealed::Sealed for $name<'_> {}

        impl<'a> Reader<'a> for $name<'a> {
            type Index = $index;
            type Value = $value;

            const NAME: &'static str = $heap;

            fn new(bytes: &'a [u8]) -> $name<'a> {
                $name {
                    bytes: &bytes,
                }
            }

            fn at_index(&$s, $val: Self::Index) -> std::result::Result<Self::Value, DLLError> {
                $e
            }
        }

        impl std::fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}

fn map_heap_error(heap: &'static str, error: ScrollError) -> DLLError {
    match error {
        ScrollError::BadOffset(offset) => ParseError::HeapOutOfRange { heap, offset }.into(),
        ScrollError::TooBig { len, .. } => ParseError::Truncated { offset: len }.into(),
        other => other.into(),
    }
}

fn read_bytes<'a>(heap: &'static str, bytes: &'a [u8], idx: usize) -> std::result::Result<&'a [u8], DLLError> {
    let mut offset = idx;

    let compressed::Unsigned(size) = bytes.gread(&mut offset).map_err(|error| map_heap_error(heap, error))?;

    bytes
        .pread_with(offset, size as usize)
        .map_err(|error| map_heap_error(heap, error))
}

heap_reader!(
    /// Reader for the `#Strings` heap.
    ///
    /// Entries are null-terminated UTF-8 strings. Index `0` resolves to the empty string.
    ///
    /// See ECMA-335, II.24.2.3.
    StringsReader,
    "#Strings",
    index::String,
    &'a str,
    |self, idx| {
        self.bytes
            .pread_with(idx.0, StrCtx::Delimiter(0))
            .map_err(|error| map_heap_error(Self::NAME, error))
    }
);
heap_reader!(
    /// Reader for the `#Blob` heap.
    ///
    /// Entries are compressed-length-prefixed byte arrays.
    ///
    /// See ECMA-335, II.24.2.4.
    BlobReader,
    "#Blob",
    index::Blob,
    &'a [u8],
    |self, idx| read_bytes(Self::NAME, self.bytes, idx.0)
);
heap_reader!(
    /// Reader for the `#GUID` heap.
    ///
    /// Entries are 16-byte GUID values addressed by 1-based indices. The null index, `0`, resolves to
    /// the all-zero GUID, as it does in CoreCLR.
    ///
    /// See ECMA-335, II.24.2.5.
    GUIDReader,
    "#GUID",
    index::GUID,
    [u8; 16],
    |self, idx| {
        let mut buf = [0_u8; 16];
        let Some(entry) = idx.0.checked_sub(1) else {
            return Ok(buf);
        };
        let mut offset = entry.checked_mul(16).ok_or(ParseError::HeapOutOfRange {
            heap: Self::NAME,
            offset: idx.0,
        })?;
        self.bytes
            .gread_inout_with(&mut offset, &mut buf, scroll::LE)
            .map_err(|error| map_heap_error(Self::NAME, error))?;
        Ok(buf)
    }
);
heap_reader!(
    /// Reader for the `#US` heap.
    ///
    /// Entries are compressed-length-prefixed UTF-16 data with a trailing special-byte flag.
    /// This reader returns the UTF-16 code units and discards the trailing flag byte. An entry of
    /// length zero has no flag byte and resolves to the empty string; the first entry, at index `0`,
    /// is always one.
    ///
    /// See ECMA-335, II.24.2.4.
    UserStringReader,
    "#US",
    usize,
    Vec<u16>,
    |self, idx| {
        let bytes = read_bytes(Self::NAME, self.bytes, idx)?;

        let num_utf16 = bytes.len().saturating_sub(1) / 2;
        let offset = &mut 0;
        let chars = (0..num_utf16)
            .map(|_| {
                bytes
                    .gread_with::<u16>(offset, scroll::LE)
                    .map_err(|error| map_heap_error(Self::NAME, error))
            })
            .collect::<std::result::Result<_, DLLError>>()?;

        Ok(chars)
    }
);

fn write_bytes(bytes: &[u8]) -> scroll::Result<Vec<u8>> {
    let len = bytes.len();

    let mut buf = vec![0_u8; len];

    let len_size = buf.pwrite(compressed::Unsigned(len as u32), 0)?;

    buf.extend(vec![0_u8; len_size]);

    buf.pwrite(bytes, len_size)?;

    Ok(buf)
}

/// Write-side abstraction for one metadata heap stream.
///
/// Implementations build heap bytes and return the corresponding heap index for each inserted
/// value. Concrete writers in this module use a hash-based cache to intern repeated inputs so the
/// same value maps to the same index during one write session.
///
/// In this crate, these writers are constructed by [`crate::resolution::write`] while emitting a
/// [`crate::resolution::Resolution`].
///
/// This trait is sealed: only the writers in this module implement it.
pub trait Writer: sealed::Sealed {
    /// Heap index type produced by this writer.
    type Index;
    /// Value type accepted by this writer.
    type Value: ?Sized;

    /// Creates an empty writer, including any required heap sentinel bytes.
    fn new() -> Self;

    /// Writes `value` into the heap (or reuses an interned entry) and returns its index.
    ///
    /// # Errors
    ///
    /// Returns an error when the heap-specific encoding fails.
    fn write(&mut self, value: &Self::Value) -> std::result::Result<Self::Index, DLLError>;

    /// Returns the finalized heap stream bytes.
    fn into_vec(self) -> Vec<u8>;
}

macro_rules! heap_writer {
    ($(#[$meta:meta])* $name:ident, ($buf:expr, $map:expr), $index:ty, $value:ty, |$s:ident, $n:ident| $e:expr) => {
        $(#[$meta])*
        pub struct $name {
            buffer: Vec<u8>,
            index_cache: HashMap<u64, <Self as Writer>::Index>,
        }

        impl sealed::Sealed for $name {}

        impl Writer for $name {
            type Index = $index;
            type Value = $value;

            fn new() -> Self {
                $name {
                    buffer: $buf,
                    index_cache: $map,
                }
            }

            fn into_vec(self) -> Vec<u8> {
                self.buffer
            }

            fn write(&mut $s, $n: &Self::Value) -> std::result::Result<Self::Index, DLLError> {
                let h = hash($n);

                Ok(match $s.index_cache.get(&h) {
                    Some(&i) => i,
                    None => {
                        let idx = $e;
                        $s.index_cache.insert(h, idx);
                        idx
                    }
                })
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(stringify!($name))
            }
        }
    };
}

heap_writer!(
    /// Writer for the `#Strings` heap.
    ///
    /// Emits null-terminated UTF-8 strings and interns repeated strings by hash.
    ///
    /// See ECMA-335, II.24.2.3.
    StringsWriter,
    (vec![0], HashMap::from([(hash(""), 0.into())])),
    index::String,
    str,
    |self, value| {
        let start = self.buffer.len();
        self.buffer.extend(value.as_bytes());
        self.buffer.push(0_u8);
        index::String(start)
    }
);
heap_writer!(
    /// Writer for the `#Blob` heap.
    ///
    /// Emits compressed-length-prefixed blob payloads and interns repeated byte arrays by hash.
    ///
    /// See ECMA-335, II.24.2.4.
    BlobWriter,
    (vec![0], HashMap::from([(hash(&[] as &Self::Value), 0.into())])),
    index::Blob,
    [u8],
    |self, value| {
        let start = self.buffer.len();
        self.buffer.extend(write_bytes(value)?);
        index::Blob(start)
    }
);
heap_writer!(
    /// Writer for the `#GUID` heap.
    ///
    /// Emits 16-byte GUID entries and returns 1-based heap indices.
    ///
    /// See ECMA-335, II.24.2.5.
    GUIDWriter,
    (vec![], HashMap::new()),
    index::GUID,
    [u8; 16],
    |self, value| {
        let start = self.buffer.len();
        self.buffer.extend(value);
        index::GUID(((start + 1) / 16) + 1)
    }
);
heap_writer!(
    /// Writer for the `#US` heap.
    ///
    /// Emits compressed-length-prefixed UTF-16 strings with the trailing special-byte flag and
    /// interns repeated inputs by hash.
    ///
    /// See ECMA-335, II.24.2.4.
    UserStringWriter,
    // The empty blob at index 0 is not a string. CoreCLR rejects a `ldstr` that refers to it.
    (vec![0], HashMap::new()),
    usize,
    [u16],
    |self, value| {
        let final_byte = value.iter().any(|u| {
            let [high, low] = u.to_be_bytes();
            high != 0 || matches!(low, 0x01..=0x08 | 0x0E..=0x1F | 0x27 | 0x2D | 0x7F)
        }) as u8;

        let start = self.buffer.len();
        self.buffer.extend(write_bytes(
            &value
                .iter()
                .flat_map(|&u| u.to_le_bytes())
                .chain(std::iter::once(final_byte))
                .collect::<Vec<_>>(),
        )?);
        start
    }
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heap_out_of_range_is_structured_parse_error() {
        let strings = StringsReader::new(&[0]);
        let result = std::panic::catch_unwind(|| strings.at_index(index::String(4)))
            .expect("out-of-range heap index should not panic");

        assert!(matches!(
            result,
            Err(DLLError::Parse(ParseError::HeapOutOfRange {
                heap: "#Strings",
                offset: 4,
            }))
        ));
    }

    #[test]
    fn null_guid_index_is_the_zero_guid() {
        let bytes: Vec<u8> = (1..=32).collect();
        for guids in [GUIDReader::new(&bytes), GUIDReader::new(&[])] {
            assert_eq!(guids.at_index(index::GUID(0)).unwrap(), [0; 16]);
        }

        let guids = GUIDReader::new(&bytes);
        assert_eq!(guids.at_index(index::GUID(1)).unwrap(), bytes[..16]);
        assert_eq!(guids.at_index(index::GUID(2)).unwrap(), bytes[16..]);
        assert!(guids.at_index(index::GUID(3)).is_err());
        assert!(matches!(
            guids.at_index(index::GUID(usize::MAX)),
            Err(DLLError::Parse(ParseError::HeapOutOfRange {
                heap: "#GUID",
                offset: usize::MAX,
            }))
        ));
    }

    #[test]
    fn empty_user_string_entry_is_the_empty_string() {
        // The mandatory first entry, then "" and "a" as compilers write them.
        let bytes = [0, 1, 0, 3, b'a', 0, 0];
        let strings = UserStringReader::new(&bytes);
        assert_eq!(strings.at_index(0).unwrap(), []);
        assert_eq!(strings.at_index(1).unwrap(), []);
        assert_eq!(strings.at_index(3).unwrap(), [u16::from(b'a')]);
        // Nothing follows the entry's length byte.
        assert_eq!(UserStringReader::new(&[0]).at_index(0).unwrap(), []);
        assert!(UserStringReader::new(&[]).at_index(0).is_err());
    }

    #[test]
    fn empty_user_strings_have_an_entry_of_their_own() {
        let mut strings = UserStringWriter::new();
        // II.24.2.4: even an empty string has a terminal byte, unlike the empty blob at index 0.
        assert_eq!(strings.write(&[]).unwrap(), 1);
        assert_eq!(strings.write(&[]).unwrap(), 1);
        assert_eq!(strings.into_vec(), [0, 1, 0]);
    }

    #[test]
    fn empty_string_and_blob_entries_are_defined() {
        assert_eq!(StringsReader::new(&[0]).at_index(index::String(0)).unwrap(), "");
        assert_eq!(BlobReader::new(&[0]).at_index(index::Blob(0)).unwrap(), []);
    }

    #[test]
    fn oversized_blob_length_is_an_error() {
        for bytes in [&[0x7F, 1][..], &[0xDF, 0xFF, 0xFF, 0xFF, 1]] {
            assert!(BlobReader::new(bytes).at_index(index::Blob(0)).is_err());
            assert!(UserStringReader::new(bytes).at_index(0).is_err());
        }
    }
}
