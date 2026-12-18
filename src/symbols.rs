//! Shared CodeView symbol records referenced by the DBI global/public indexes.

use std::io;

use derive_getters::Getters;

use crate::codeview::PrefixedRecord;
use crate::codeview::symbols::SymbolRecord;
use crate::result::{Error, Result};

/// The shared symbol record stream identified by DBI's `sym_record_stream_index`.
///
/// This is distinct from the global and public hash-index streams. Records are
/// decoded into a vector in stream order; vector indices are not the byte
/// offsets stored in those indexes. Module-local symbols live in module streams.
#[derive(Debug, Getters)]
pub struct Symbols {
    records: Vec<SymbolRecord>,
}

impl Symbols {
    pub(crate) fn read<R: io::Read>(mut input: R) -> Result<Self> {
        let mut records: Vec<SymbolRecord> = vec![];
        let mut record_index = 0usize;
        loop {
            match PrefixedRecord::decode_or_terminator(&mut input) {
                Ok(Some(record)) => {
                    record_index += 1;
                    records.push(record.into_inner());
                }
                Ok(None) => break,
                Err(e) => {
                    return Err(Error::EncodingFailed(declio::Error::new(format!(
                        "global symbol stream: record #{record_index}: {e}"
                    ))));
                }
            }
        }
        Ok(Self { records })
    }
}

#[cfg(test)]
mod tests {
    use declio::Encode;

    use super::*;

    fn prefixed(record: SymbolRecord) -> Vec<u8> {
        let mut bytes = Vec::new();
        PrefixedRecord(record).encode((), &mut bytes).unwrap();
        bytes
    }

    #[test]
    fn reads_records_and_clean_terminators() {
        assert!(Symbols::read(&[][..]).unwrap().records.is_empty());
        for terminator in [[0u8, 0], [1, 0]] {
            assert!(
                Symbols::read(terminator.as_slice())
                    .unwrap()
                    .records
                    .is_empty()
            );
        }

        let mut bytes = prefixed(SymbolRecord::ScopeEnd);
        bytes.extend(prefixed(SymbolRecord::Skip));
        bytes.extend_from_slice(&[0, 0]);
        let symbols = Symbols::read(bytes.as_slice()).unwrap();
        assert!(matches!(
            symbols.records.as_slice(),
            [SymbolRecord::ScopeEnd, SymbolRecord::Skip]
        ));
    }

    #[test]
    fn reports_record_index_for_partial_prefix_and_truncated_body() {
        for bytes in [vec![2u8], vec![4, 0, 2, 0]] {
            let error = Symbols::read(bytes.as_slice()).unwrap_err();
            assert!(error.to_string().contains("record #0"), "{error}");
        }

        let mut bytes = prefixed(SymbolRecord::ScopeEnd);
        bytes.extend_from_slice(&[4, 0, 2, 0]);
        let error = Symbols::read(bytes.as_slice()).unwrap_err();
        assert!(error.to_string().contains("record #1"), "{error}");
    }
}
