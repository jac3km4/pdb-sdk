//! Public-symbol indexes and address/thunk maps, separate from symbol records.

use std::collections::BTreeMap;
use std::io::{self, Read};

use declio::ctx::Len;
use declio::{Decode, Encode, EncodedSize};
use derive_getters::Getters;

use crate::codeview::symbols::Public;
use crate::result::Result;
use crate::symbol_map::SymbolMap;
use crate::{SymbolOffset, codecs, constants};

/// The public-symbol hash index with address and thunk maps.
///
/// Public records reside in the separate shared symbol record stream. A PDB
/// public symbol is not necessarily a PE export. This type exposes the parsed
/// maps, but does not implement name or nearest-address lookup.
#[derive(Debug, Getters)]
pub struct Publics {
    /// Hash index referring to records in the shared symbol record stream.
    map: SymbolMap,
    /// Symbol-record byte offsets ordered by the public symbols' addresses.
    address_map: Vec<SymbolOffset>,
    /// Raw thunk-map entries; no thunk resolution is performed.
    thunk_map: Vec<u32>,
}

impl Publics {
    pub(crate) fn from_publics(publics: &BTreeMap<SymbolOffset, Public>) -> Result<Self> {
        let index = SymbolMap::from_symbols(publics)?;

        let mut address_map: Vec<_> = publics.keys().copied().collect();
        address_map.sort_by_key(|off| publics.get(off).map(|sym| &sym.offset));

        Ok(Self {
            map: index,
            address_map,
            thunk_map: vec![],
        })
    }

    pub(crate) fn read_with_header<R>(mut input: R) -> Result<Self>
    where
        R: io::Read,
    {
        let header = PublicsHeader::decode((), &mut input)?;
        let mut gsi_stream = input.by_ref().take(u64::from(header.sym_hash));
        let globals = SymbolMap::read_with_header(&mut gsi_stream)?;
        if gsi_stream.limit() != 0 {
            return Err(
                declio::Error::new("publics sym_hash size does not match GSI payload").into(),
            );
        }
        if !header.addr_map.is_multiple_of(4) {
            return Err(
                declio::Error::new("publics address map size is not a multiple of 4").into(),
            );
        }
        let address_count = header.addr_map / 4;
        let address_map = codecs::fixed_list::decode(
            (Len(address_count as usize), constants::ENDIANESS),
            &mut input,
        )?;
        let thunk_map = codecs::fixed_list::decode(
            (Len(header.num_thunks as usize), constants::ENDIANESS),
            &mut input,
        )?;

        Ok(Self {
            map: globals,
            address_map,
            thunk_map,
        })
    }

    pub(crate) fn write_with_header<S>(&self, sink: &mut S) -> Result<()>
    where
        S: io::Write,
    {
        let gsi_header = self.map.get_header()?;
        let sym_hash = gsi_header
            .encoded_size(())
            .checked_add(self.map.encoded_size(()))
            .and_then(|size| u32::try_from(size).ok())
            .ok_or_else(|| declio::Error::new("publics GSI size exceeds u32"))?;
        let addr_map = u32::try_from(self.address_map.encoded_size(()))
            .map_err(|_| declio::Error::new("publics address map size exceeds u32"))?;
        let header = PublicsHeader {
            sym_hash,
            addr_map,
            num_thunks: 0,
            size_of_thunk: 0,
            i_sect_thunk_table: 0,
            reserved: [0; 2],
            off_thunk_table: 0,
            num_sections: 0,
        };
        header.encode((), sink)?;
        gsi_header.encode((), sink)?;
        self.map.encode((), sink)?;
        self.address_map.encode(((),), sink)?;

        Ok(())
    }
}

#[derive(Debug, Encode, Decode)]
#[declio(ctx_is = "constants::ENDIANESS")]
struct PublicsHeader {
    sym_hash: u32,
    addr_map: u32,
    num_thunks: u32,
    size_of_thunk: u32,
    i_sect_thunk_table: u16,
    reserved: [u8; 2],
    off_thunk_table: u32,
    num_sections: u32,
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::codeview::DataRegionOffset;
    use crate::codeview::symbols::PublicProperties;
    use crate::utils::StrBuf;

    fn public_at(segment: u16, offset: u32, name: &str) -> Public {
        Public {
            properties: PublicProperties::new(),
            offset: DataRegionOffset::new(offset, segment),
            name: StrBuf::new(name),
        }
    }

    fn valid_gsi() -> Vec<u8> {
        let map = SymbolMap::from_symbols(&BTreeMap::<SymbolOffset, Public>::new()).unwrap();
        let mut bytes = Vec::new();
        map.write_with_header(&mut bytes).unwrap();
        bytes
    }

    fn publics_input(sym_hash: u32, addr_map: u32, num_thunks: u32, payload: &[u8]) -> Vec<u8> {
        let header = PublicsHeader {
            sym_hash,
            addr_map,
            num_thunks,
            size_of_thunk: 0,
            i_sect_thunk_table: 0,
            reserved: [0; 2],
            off_thunk_table: 0,
            num_sections: 0,
        };
        let mut bytes = Vec::new();
        header.encode((), &mut bytes).unwrap();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn rejects_truncated_or_mismatched_gsi_and_large_maps() {
        let gsi = valid_gsi();
        let gsi_len = gsi.len() as u32;
        for sym_hash in [u32::MAX, gsi_len - 1, gsi_len + 1] {
            let bytes = publics_input(sym_hash, 0, 0, &gsi);
            assert!(
                Publics::read_with_header(bytes.as_slice()).is_err(),
                "sym_hash={sym_hash}"
            );
        }
        for (addr_map, num_thunks) in [(u32::MAX - 3, 0), (0, u32::MAX)] {
            let bytes = publics_input(gsi_len, addr_map, num_thunks, &gsi);
            assert!(
                Publics::read_with_header(bytes.as_slice()).is_err(),
                "addr_map={addr_map}, num_thunks={num_thunks}"
            );
        }
    }

    #[test]
    fn rejects_unaligned_address_map_size() {
        let gsi = valid_gsi();
        for addr_map in [1, 2, 3, 5] {
            let bytes = publics_input(gsi.len() as u32, addr_map, 0, &gsi);
            assert!(
                Publics::read_with_header(bytes.as_slice()).is_err(),
                "addr_map={addr_map}"
            );
        }
    }

    #[test]
    fn from_publics_sorts_address_map_by_segment_and_offset() {
        let mut map = BTreeMap::new();
        map.insert(SymbolOffset(0), public_at(2, 0, "a"));
        map.insert(SymbolOffset(20), public_at(1, 100, "b"));
        map.insert(SymbolOffset(40), public_at(1, 10, "c"));
        map.insert(SymbolOffset(60), public_at(3, 0, "d"));

        let publics = Publics::from_publics(&map).unwrap();
        assert_eq!(
            publics.address_map(),
            &[
                SymbolOffset(40),
                SymbolOffset(20),
                SymbolOffset(0),
                SymbolOffset(60),
            ]
        );
        assert!(publics.thunk_map().is_empty());
    }

    #[test]
    fn write_and_read_roundtrip_preserves_maps_and_position() {
        let mut map = BTreeMap::new();
        map.insert(SymbolOffset(0), public_at(2, 0, "first"));
        map.insert(SymbolOffset(20), public_at(1, 100, "second"));
        map.insert(SymbolOffset(40), public_at(1, 10, "third"));
        let publics = Publics::from_publics(&map).unwrap();

        let mut bytes = Vec::new();
        publics.write_with_header(&mut bytes).unwrap();
        let mut reader = Cursor::new(bytes.clone());
        let decoded = Publics::read_with_header(&mut reader).unwrap();
        assert_eq!(reader.position(), bytes.len() as u64);
        assert_eq!(decoded.address_map(), publics.address_map());
        assert_eq!(decoded.thunk_map(), publics.thunk_map());

        let mut roundtrip = Vec::new();
        decoded.write_with_header(&mut roundtrip).unwrap();
        assert_eq!(roundtrip, bytes);
    }
}
