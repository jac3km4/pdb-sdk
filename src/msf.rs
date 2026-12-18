//! MSF 7.0 block layout and logical stream I/O.
//!
//! Stream bytes may cross noncontiguous blocks; positions are logical byte
//! offsets, independent of physical file offsets and final-block padding.
//! See LLVM's [MSF guide](https://llvm.org/docs/PDB/MsfFile.html).

use std::fmt;
use std::io::{self, Read};

use declio::{Decode, Encode, EncodedSize, magic_bytes};

use crate::result::Result;
use crate::{BufMsfStream, constants};

pub(crate) const DEFAULT_BLOCK_SIZE: u32 = 4096;
pub(crate) const EMPTY_BLOCK: &[u8] = &[0; DEFAULT_BLOCK_SIZE as usize];
pub(crate) const FULL_BLOCK: &[u8] = &[0xff; DEFAULT_BLOCK_SIZE as usize];

pub(crate) fn validate_file_extent(extent: u64) -> io::Result<()> {
    // LLVM limits MSF files with 4096-byte blocks to UINT32_MAX bytes.
    if extent > u64::from(u32::MAX) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "MSF file extent exceeds the supported 4096-byte block limit",
        ));
    }
    Ok(())
}

magic_bytes! {
    #[derive(Debug)]
    pub(crate) MsfHeader(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
}

#[derive(Debug, Encode, Decode)]
#[declio(ctx_is = "constants::ENDIANESS")]
pub(crate) struct SuperBlock {
    pub magic: MsfHeader,
    pub block_size: u32,
    pub free_block_map_block: u32,
    pub num_blocks: u32,
    pub num_dir_bytes: u32,
    pub unknown: u32,
    pub block_map_addr: BlockIndex,
}

impl SuperBlock {
    /// Gets the absolute byte offset of the block map.
    pub fn block_map_offset(&self) -> u64 {
        self.block_map_addr.to_file_pos(self.block_size)
    }

    pub fn validate(&self, file_len: u64) -> Result<()> {
        let invalid = |message| io::Error::new(io::ErrorKind::InvalidData, message);
        if !matches!(
            self.block_size,
            512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768
        ) {
            return Err(invalid("unsupported MSF block size").into());
        }
        if u64::from(self.num_blocks) * u64::from(self.block_size) > file_len {
            return Err(invalid("MSF file is shorter than its declared block count").into());
        }
        if !matches!(self.free_block_map_block, 1 | 2)
            || self.free_block_map_block >= self.num_blocks
            || self.block_map_addr.0 >= self.num_blocks
        {
            return Err(invalid("invalid MSF metadata block reference").into());
        }
        if self.num_dir_bytes < 4
            || !self.num_dir_bytes.is_multiple_of(4)
            || u64::from(self.block_map_blocks()) * 4 > u64::from(self.block_size)
        {
            return Err(invalid("invalid MSF directory size").into());
        }
        Ok(())
    }

    /// Returns the number of directory blocks listed in the block-map block.
    pub fn block_map_blocks(&self) -> u32 {
        self.num_dir_bytes.div_ceil(self.block_size)
    }
}

#[derive(Debug, Default)]
pub(crate) struct MsfStreamLayout {
    pub blocks: Vec<BlockIndex>,
    pub byte_size: u32,
}

impl MsfStreamLayout {
    /// Creates a new MSF stream layout.
    pub fn new(blocks: Vec<BlockIndex>, byte_size: u32) -> Self {
        Self { blocks, byte_size }
    }
}

/// A logical view bounded by the directory's stream size, excluding block padding.
#[derive(Debug)]
pub(crate) struct MsfStream<'a, R> {
    layout: &'a MsfStreamLayout,
    inner: R,
    position: u64,
    block_size: u32,
}

impl<'a, R> MsfStream<'a, R> {
    /// Creates a new reader for an MSF stream given its layout and block size.
    pub fn new(inner: R, layout: &'a MsfStreamLayout, block_size: u32) -> Self {
        Self {
            inner,
            layout,
            position: 0,
            block_size,
        }
    }

    /// Returns the length of the stream in bytes.
    pub fn length(&self) -> u32 {
        self.layout.byte_size
    }

    /// Returns whether the stream has reached the end of file.
    pub fn is_eof(&self) -> bool {
        self.position >= u64::from(self.layout.byte_size)
    }
}

impl<'a, R> io::Read for MsfStream<'a, R>
where
    R: io::Read + io::Seek,
{
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.is_eof() {
            return Ok(0);
        }
        let block_size = u64::from(self.block_size);
        if block_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero MSF block size",
            ));
        }
        let cur = self.position / block_size;
        let offset = self.position % block_size;
        let block = self.layout.blocks.get(cur as usize).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing MSF stream block")
        })?;
        self.inner.seek(io::SeekFrom::Start(
            block.to_file_pos(self.block_size) + offset,
        ))?;
        let rem_stream = u64::from(self.layout.byte_size) - self.position;
        let len = rem_stream.min(block_size - offset).min(buf.len() as u64) as usize;
        let read = self.inner.read(&mut buf[..len])?;
        self.position += read as u64;
        Ok(read)
    }
}

impl<'a, R> io::Seek for MsfStream<'a, R>
where
    R: io::Seek,
{
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        let target = match pos {
            io::SeekFrom::Start(pos) => Some(pos),
            io::SeekFrom::End(offset) => {
                u64::from(self.layout.byte_size).checked_add_signed(offset)
            }
            io::SeekFrom::Current(offset) => self.position.checked_add_signed(offset),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid MSF seek target"))?;
        if self.block_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "zero MSF block size",
            ));
        }
        if target < u64::from(self.layout.byte_size) {
            let cur = (target / u64::from(self.block_size)) as usize;
            let block = self.layout.blocks.get(cur).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing MSF stream block")
            })?;
            let offset = target % u64::from(self.block_size);
            self.inner.seek(io::SeekFrom::Start(
                block.to_file_pos(self.block_size) + offset,
            ))?;
        }
        self.position = target;
        Ok(target)
    }
}

pub(crate) type DefaultMsfStreamWriter<'a, S> = MsfStreamWriter<'a, S, DEFAULT_BLOCK_SIZE>;

pub(crate) struct MsfStreamWriter<'a, S, const BLOCK_SIZE: u32> {
    sink: &'a mut S,
    blocks: Vec<BlockIndex>,
    position: u32,
}

impl<'a, S, const BLOCK_SIZE: u32> MsfStreamWriter<'a, S, BLOCK_SIZE> {
    /// Creates a new MSF stream writer.
    pub fn new(sink: &'a mut S) -> Self {
        Self {
            sink,
            blocks: vec![],
            position: 0,
        }
    }

    /// Gets the current byte position within the stream.
    pub fn position(&self) -> u32 {
        self.position
    }

    fn advance_block(&mut self) -> io::Result<()>
    where
        S: io::Write + io::Seek,
    {
        // A failed or zero-length data write may already have acquired this block.
        if self.blocks.len() > (self.position / BLOCK_SIZE) as usize {
            return Ok(());
        }
        loop {
            let position = self.sink.stream_position()?;
            let block_size = u64::from(BLOCK_SIZE);
            let block_index = u32::try_from(position / block_size).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "MSF block index exceeds u32")
            })?;
            let offset = position % block_size;
            let end = position.checked_add(block_size - offset).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "MSF file extent overflow")
            })?;
            if BLOCK_SIZE == DEFAULT_BLOCK_SIZE {
                validate_file_extent(end)?;
            }
            if matches!(block_index % BLOCK_SIZE, 1 | 2) {
                // Resume within either FPM block after a partially successful write.
                let mut remaining = block_size - offset;
                while remaining != 0 {
                    let len = remaining.min(FULL_BLOCK.len() as u64) as usize;
                    self.sink.write_all(&FULL_BLOCK[..len])?;
                    remaining -= len as u64;
                }
                continue;
            }
            if offset != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MSF stream must start at a block boundary",
                ));
            }
            self.blocks.push(BlockIndex(block_index));
            return Ok(());
        }
    }

    /// Finishes writing the stream, padding the final block to block boundaries, and returns the layout.
    pub fn finish(self) -> io::Result<MsfStreamLayout>
    where
        S: io::Write + io::Seek,
    {
        let mut rem = (BLOCK_SIZE - self.position % BLOCK_SIZE) % BLOCK_SIZE;
        while rem != 0 {
            let len = (rem as usize).min(EMPTY_BLOCK.len());
            self.sink.write_all(&EMPTY_BLOCK[..len])?;
            rem -= len as u32;
        }

        Ok(MsfStreamLayout::new(self.blocks, self.position))
    }
}

impl<'a, W, const BLOCK_SIZE: u32> io::Write for MsfStreamWriter<'a, W, BLOCK_SIZE>
where
    W: io::Write + io::Seek,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let index_in_block = self.position % BLOCK_SIZE;
        if index_in_block == 0 && !buf.is_empty() {
            self.advance_block()?;
        }

        let rem = BLOCK_SIZE - self.position % BLOCK_SIZE;
        let len = (rem as usize).min(buf.len());
        if len as u64 + u64::from(self.position) > u64::from(u32::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MSF stream size exceeds u32",
            ));
        }

        let written = self.sink.write(&buf[..len])?;
        self.position += written as u32;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}

#[derive(Debug)]
pub(crate) struct FreeBlockMap(#[allow(unused)] Vec<u8>);

impl FreeBlockMap {
    /// Calculates the stream layout for the Free Block Map.
    pub fn layout(main: &SuperBlock) -> MsfStreamLayout {
        let intervals = main.num_blocks.div_ceil(8 * main.block_size);
        let byte_size = main.num_blocks.div_ceil(8);
        let mut blocks = Vec::with_capacity(intervals as usize);
        let mut fpm_block = main.free_block_map_block;
        for _ in 0..intervals {
            blocks.push(BlockIndex(fpm_block));
            fpm_block += main.block_size;
        }
        MsfStreamLayout { blocks, byte_size }
    }

    /// Writes the free block map to the sink.
    pub fn write<S>(main: &SuperBlock, sink: &mut S) -> Result<()>
    where
        S: io::Write + io::Seek,
    {
        // assumes every block in the file is used and unset each bit accordingly
        let layout = Self::layout(main);
        let mut bit = 0;
        for block in layout.blocks {
            sink.seek(io::SeekFrom::Start(block.to_file_pos(main.block_size)))?;
            let available = (main.num_blocks - bit).min(main.block_size * 8);
            let mut zero_bytes = (available / 8) as usize;
            bit += (zero_bytes as u32) * 8;
            while zero_bytes != 0 {
                let len = zero_bytes.min(EMPTY_BLOCK.len());
                sink.write_all(&EMPTY_BLOCK[..len])?;
                zero_bytes -= len;
            }

            if !available.is_multiple_of(8) {
                let mut byte = 0;
                for i in 0..available % 8 {
                    byte |= 1 << i;
                }
                sink.write_all(&[!byte])?;
                break;
            }
        }
        Ok(())
    }

    #[allow(unused)]
    /// Reads the free block map from the MSF stream.
    pub fn read<R>(mut inner: BufMsfStream<'_, R>) -> Result<FreeBlockMap>
    where
        R: io::Read + io::Seek,
    {
        let mut buf = Vec::with_capacity(inner.get_ref().length() as usize);
        inner.read_to_end(&mut buf)?;
        Ok(FreeBlockMap(buf))
    }
}

#[derive(Debug, Clone, Copy, Encode, Decode)]
#[declio(ctx_is = "constants::ENDIANESS")]
pub(crate) struct BlockIndex(pub u32);

impl BlockIndex {
    #[inline]
    fn to_file_pos(self, block_size: u32) -> u64 {
        self.0 as u64 * block_size as u64
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Encode, Decode, EncodedSize)]
#[declio(ctx_is = "constants::ENDIANESS")]
/// A 16-bit MSF stream reference used by PDB records.
///
/// `0xffff` denotes an absent stream in fields that permit it. This is a stream
/// number, not a block number or a byte offset.
pub struct StreamIndex(pub(crate) u16);

impl fmt::Debug for StreamIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl From<StreamIndex> for u16 {
    fn from(idx: StreamIndex) -> Self {
        idx.0
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};

    use super::{
        BlockIndex, DEFAULT_BLOCK_SIZE, DefaultMsfStreamWriter, FreeBlockMap, MsfHeader, MsfStream,
        MsfStreamLayout, MsfStreamWriter, SuperBlock,
    };

    // Keep only the written suffix, even when physical positions are above 4 GiB.
    struct VirtualSink {
        base: u64,
        inner: Cursor<Vec<u8>>,
        fail_at: Option<u64>,
        fail_kind: io::ErrorKind,
        zero_at: Option<u64>,
    }

    impl VirtualSink {
        fn new(base: u64) -> Self {
            Self {
                base,
                inner: Cursor::new(Vec::new()),
                fail_at: None,
                fail_kind: io::ErrorKind::Interrupted,
                zero_at: None,
            }
        }
    }

    impl Write for VirtualSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let position = self.base + self.inner.position();
            if self.fail_at == Some(position) {
                self.fail_at = None;
                return Err(io::Error::new(self.fail_kind, "injected write failure"));
            }
            if self.zero_at == Some(position) {
                self.zero_at = None;
                return Ok(0);
            }
            let len = self
                .fail_at
                .filter(|&at| at > position)
                .map_or(buf.len(), |at| buf.len().min((at - position) as usize));
            self.inner.write(&buf[..len])
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Read for VirtualSink {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl Seek for VirtualSink {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let local = match pos {
                SeekFrom::Start(position) => SeekFrom::Start(
                    position
                        .checked_sub(self.base)
                        .ok_or_else(|| io::Error::other("seek before virtual base"))?,
                ),
                other => other,
            };
            self.inner.seek(local).map(|position| self.base + position)
        }
    }

    fn test_super_block(block_size: u32, num_blocks: u32) -> SuperBlock {
        SuperBlock {
            magic: MsfHeader,
            block_size,
            free_block_map_block: 1,
            num_blocks,
            num_dir_bytes: 4,
            unknown: 0,
            block_map_addr: BlockIndex(3),
        }
    }

    fn expected_fpm_bytes(block_size: u32, num_blocks: u32) -> Vec<(u64, Vec<u8>)> {
        let mut blocks = Vec::new();
        let mut remaining = num_blocks;
        let mut fpm_block = 1u32;
        while remaining != 0 {
            let available = remaining.min(block_size * 8);
            let mut bytes = vec![0u8; (available / 8) as usize];
            if !available.is_multiple_of(8) {
                let rem = available % 8;
                bytes.push(!((1u8 << rem) - 1));
            }
            blocks.push((u64::from(fpm_block) * u64::from(block_size), bytes));
            remaining -= available;
            fpm_block += block_size;
        }
        blocks
    }

    #[test]
    fn free_block_map_layout_and_write_mark_used_blocks() {
        for (block_size, num_blocks, expected_blocks, expected_bytes) in [
            (4096u32, 3u32, vec![1u32], 1u32),
            (4096, 8, vec![1], 1),
            (4096, 9, vec![1], 2),
            (4096, 16, vec![1], 2),
            (512, 4096, vec![1], 512),
            (512, 4097, vec![1, 513], 513),
            (512, 4105, vec![1, 513], 514),
        ] {
            let super_block = test_super_block(block_size, num_blocks);
            let layout = FreeBlockMap::layout(&super_block);
            assert_eq!(
                layout
                    .blocks
                    .iter()
                    .map(|block| block.0)
                    .collect::<Vec<_>>(),
                expected_blocks,
                "block_size={block_size}, num_blocks={num_blocks}"
            );
            assert_eq!(
                layout.byte_size, expected_bytes,
                "block_size={block_size}, num_blocks={num_blocks}"
            );

            let expected = expected_fpm_bytes(block_size, num_blocks);
            let last_pos = expected.last().unwrap().0;
            let mut sink = Cursor::new(vec![0xffu8; (last_pos + u64::from(block_size)) as usize]);
            FreeBlockMap::write(&super_block, &mut sink).unwrap();
            let (last_pos, last_bytes) = expected.last().unwrap();
            assert_eq!(
                sink.position(),
                last_pos + last_bytes.len() as u64,
                "block_size={block_size}, num_blocks={num_blocks}"
            );
            for (pos, bytes) in expected {
                let start = pos as usize;
                assert_eq!(
                    &sink.get_ref()[start..start + bytes.len()],
                    bytes.as_slice(),
                    "block_size={block_size}, num_blocks={num_blocks}, pos={pos}"
                );
                let end = start + block_size as usize;
                assert!(
                    sink.get_ref()[start + bytes.len()..end]
                        .iter()
                        .all(|&byte| byte == 0xff),
                    "trailing bytes overwritten at pos={pos}"
                );
            }
        }
    }

    #[test]
    fn free_block_map_empty_layout_is_empty() {
        let super_block = test_super_block(4096, 0);
        let layout = FreeBlockMap::layout(&super_block);
        assert!(layout.blocks.is_empty());
        assert_eq!(layout.byte_size, 0);
        let mut sink = Cursor::new(Vec::new());
        FreeBlockMap::write(&super_block, &mut sink).unwrap();
        assert!(sink.get_ref().is_empty());
    }

    #[test]
    fn interrupted_and_zero_writes_acquire_each_block_once() {
        let bs = u64::from(DEFAULT_BLOCK_SIZE);
        for start_block in [3, bs, bs + 1, bs + 2] {
            for zero_next in [false, true] {
                let base = start_block * bs;
                let mut sink = VirtualSink::new(base);

                // Interrupt the first data write, after any reserved FPM blocks.
                let first_data = if start_block == bs + 1 || start_block == bs + 2 {
                    (bs + 3) * bs
                } else {
                    base
                };
                sink.zero_at = zero_next.then_some(first_data);
                sink.fail_at = (!zero_next).then_some(first_data);
                let payload = patterned_bytes(bs as usize + 7);
                let mut writer = DefaultMsfStreamWriter::new(&mut sink);
                if zero_next {
                    assert_eq!(writer.write(&payload).unwrap(), 0);
                    assert_eq!(writer.position(), 0);
                }
                writer.write_all(&payload).unwrap();
                assert_eq!(writer.position() as usize, payload.len());
                let layout = writer.finish().unwrap();
                assert_eq!(layout.blocks.len(), 2);
                assert_eq!(u64::from(layout.blocks[0].0) * bs, first_data);
                let last = u64::from(layout.blocks[1].0);
                assert_eq!(sink.stream_position().unwrap(), (last + 1) * bs);
                let mut reader = MsfStream::new(sink, &layout, DEFAULT_BLOCK_SIZE);
                let mut decoded = Vec::new();
                reader.read_to_end(&mut decoded).unwrap();
                assert_eq!(decoded, payload);
                assert_eq!(reader.stream_position().unwrap(), payload.len() as u64);
            }
        }
    }

    #[test]
    fn partial_fpm_write_can_be_retried() {
        let bs = u64::from(DEFAULT_BLOCK_SIZE);
        for offset in [0, 17, bs, bs + 23] {
            let base = (bs + 1) * bs;
            let mut sink = VirtualSink::new(base);
            sink.fail_at = Some(base + offset);
            sink.fail_kind = io::ErrorKind::Other;
            let mut writer = DefaultMsfStreamWriter::new(&mut sink);
            assert_eq!(
                writer.write(b"value").unwrap_err().kind(),
                io::ErrorKind::Other
            );
            assert_eq!(writer.position(), 0);
            assert!(writer.blocks.is_empty());
            writer.write_all(b"value").unwrap();
            let layout = writer.finish().unwrap();
            assert_eq!(layout.blocks.len(), 1);
            assert_eq!(u64::from(layout.blocks[0].0), bs + 3);
            assert_eq!(sink.stream_position().unwrap(), (bs + 4) * bs);
            assert!(
                sink.inner.get_ref()[..2 * bs as usize]
                    .iter()
                    .all(|&b| b == 0xff)
            );
            let mut reader = MsfStream::new(sink, &layout, DEFAULT_BLOCK_SIZE);
            let mut decoded = Vec::new();
            reader.read_to_end(&mut decoded).unwrap();
            assert_eq!(decoded, b"value");
            assert_eq!(reader.stream_position().unwrap(), 5);
        }
    }

    #[test]
    fn physical_offsets_are_divided_before_narrowing() {
        let base = 1u64 << 32;
        let mut sink = VirtualSink::new(base);
        let mut writer = MsfStreamWriter::<_, 8192>::new(&mut sink);
        writer.write_all(b"large offset").unwrap();
        let layout = writer.finish().unwrap();
        assert_eq!(layout.blocks[0].0, (base / 8192) as u32);
        assert_eq!(sink.stream_position().unwrap(), base + 8192);
        let mut reader = MsfStream::new(sink, &layout, 8192);
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"large offset");
        assert_eq!(reader.stream_position().unwrap(), 12);
    }

    #[test]
    fn default_writer_enforces_supported_file_extent() {
        let bs = u64::from(DEFAULT_BLOCK_SIZE);
        let boundary = 1u64 << 32;
        let mut sink = VirtualSink::new(boundary - 2 * bs);
        let mut writer = DefaultMsfStreamWriter::new(&mut sink);
        writer.write_all(&vec![0x42; bs as usize]).unwrap();
        assert_eq!(writer.position(), DEFAULT_BLOCK_SIZE);
        assert_eq!(
            writer.write(b"x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(writer.position(), DEFAULT_BLOCK_SIZE);
        let layout = writer.finish().unwrap();
        assert_eq!(layout.blocks.len(), 1);
        assert_eq!(u64::from(layout.blocks[0].0), boundary / bs - 2);
        assert_eq!(sink.stream_position().unwrap(), boundary - bs);
        let mut reader = MsfStream::new(sink, &layout, DEFAULT_BLOCK_SIZE);
        let mut decoded = Vec::new();
        reader.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, vec![0x42; bs as usize]);
        assert_eq!(reader.stream_position().unwrap(), bs);

        for base in [boundary - bs, boundary, boundary + bs, u64::MAX - (bs - 1)] {
            let mut sink = VirtualSink::new(base);
            let mut writer = DefaultMsfStreamWriter::new(&mut sink);
            assert_eq!(
                writer.write(b"x").unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(writer.position(), 0);
            assert!(writer.blocks.is_empty());
            assert_eq!(sink.stream_position().unwrap(), base);
            assert!(sink.inner.get_ref().is_empty());
        }
    }

    struct LimitedReader {
        inner: Cursor<Vec<u8>>,
        max_read: usize,
        fail_next_seek: bool,
    }

    impl Read for LimitedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let len = buf.len().min(self.max_read);
            self.inner.read(&mut buf[..len])
        }
    }

    impl Seek for LimitedReader {
        fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
            let position = self.inner.seek(pos)?;
            if std::mem::take(&mut self.fail_next_seek) {
                return Err(io::Error::other("injected seek failure"));
            }
            Ok(position)
        }
    }

    fn patterned_bytes(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn fragmented_bytes(payload: &[u8], block_size: usize) -> (Vec<u8>, MsfStreamLayout) {
        let blocks: Vec<_> = [7, 2, 9, 4]
            .into_iter()
            .take(payload.len().div_ceil(block_size))
            .map(BlockIndex)
            .collect();
        // Poison gaps and padding so a physical overread cannot match the payload.
        let mut bytes = vec![0xa5; 10 * block_size];
        for (chunk, block) in payload.chunks(block_size).zip(&blocks) {
            let start = block.0 as usize * block_size;
            bytes[start..start + chunk.len()].copy_from_slice(chunk);
        }
        (bytes, MsfStreamLayout::new(blocks, payload.len() as u32))
    }

    #[test]
    fn discontiguous_stream_matches_cursor_model() {
        for block_size in [512, 1024, 2048, 4096, 8192, 16384, 32768] {
            let bs = block_size as usize;
            for len in [0, 1, bs - 1, bs, bs + 1, 2 * bs, 3 * bs + 17] {
                let expected = patterned_bytes(len);
                let (physical, layout) = fragmented_bytes(&expected, bs);
                for max_read in [usize::MAX, 1, 7, bs - 1] {
                    let inner = LimitedReader {
                        inner: Cursor::new(physical.clone()),
                        max_read,
                        fail_next_seek: false,
                    };
                    let mut stream = MsfStream::new(inner, &layout, block_size);
                    let mut model = Cursor::new(expected.as_slice());
                    for start in [0, bs - 1, bs, len, len + 3] {
                        let context =
                            format!("block={bs}, len={len}, max_read={max_read}, start={start}");
                        stream.seek(SeekFrom::Start(start as u64)).unwrap();
                        model.set_position(start as u64);
                        assert_eq!(stream.read(&mut []).unwrap(), 0);
                        let mut actual = vec![0xcc; bs + 3];
                        let count = stream.read(&mut actual).unwrap();
                        let available = len.saturating_sub(start).min(actual.len());
                        assert!(count <= available, "{context}");
                        assert_eq!(count == 0, available == 0, "{context}");
                        // Short reads are legal; compare exactly the returned prefix.
                        let mut wanted = vec![0xcc; actual.len()];
                        model.read_exact(&mut wanted[..count]).unwrap();
                        assert_eq!(actual, wanted, "{context}");
                        assert_eq!(
                            stream.stream_position().unwrap(),
                            model.position(),
                            "{context}"
                        );
                        assert_eq!(stream.is_eof(), model.position() >= len as u64, "{context}");

                        let mut actual = Vec::new();
                        let mut wanted = Vec::new();
                        assert_eq!(
                            stream.read_to_end(&mut actual).unwrap(),
                            model.read_to_end(&mut wanted).unwrap(),
                            "{context}"
                        );
                        assert_eq!(actual, wanted, "{context}");
                        assert_eq!(
                            stream.stream_position().unwrap(),
                            model.position(),
                            "{context}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn seeks_match_cursor_and_preserve_position_on_error() {
        let (bytes, layout) = fragmented_bytes(b"abcdef", 4);
        let mut stream = MsfStream::new(Cursor::new(bytes), &layout, 4);
        let mut model = Cursor::new(b"abcdef");
        for target in [
            SeekFrom::End(-3),
            SeekFrom::Current(-1),
            SeekFrom::End(3),
            SeekFrom::End(-7),
            SeekFrom::Current(i64::MIN),
            SeekFrom::Start(u64::MAX),
            SeekFrom::Current(1),
            SeekFrom::Current(i64::MIN),
            SeekFrom::Current(i64::MAX),
            SeekFrom::Start(0),
        ] {
            assert_eq!(
                stream.seek(target).map_err(|e| e.kind()),
                model.seek(target).map_err(|e| e.kind()),
                "{target:?}"
            );
            assert_eq!(
                stream.stream_position().unwrap(),
                model.position(),
                "{target:?}"
            );
        }
    }

    #[test]
    fn failed_underlying_seek_preserves_logical_position() {
        let layout = MsfStreamLayout::new(vec![BlockIndex(3), BlockIndex(1)], 7);
        let inner = LimitedReader {
            inner: Cursor::new(b"----efg-----abcd".to_vec()),
            max_read: 2,
            fail_next_seek: false,
        };
        let mut stream = MsfStream::new(inner, &layout, 4);
        stream.seek(SeekFrom::Start(2)).unwrap();
        stream.inner.fail_next_seek = true;
        assert_eq!(
            stream.seek(SeekFrom::Start(5)).unwrap_err().kind(),
            io::ErrorKind::Other
        );
        assert_eq!(stream.position, 2);
        let mut bytes = [0; 3];
        stream.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"cde");
        assert_eq!(stream.position, 5);

        stream.inner.fail_next_seek = true;
        assert!(stream.read(&mut bytes).is_err());
        assert_eq!(stream.position, 5);
        stream.read_exact(&mut bytes[..2]).unwrap();
        assert_eq!(&bytes[..2], b"fg");
        assert_eq!(stream.position, 7);
    }

    fn write_in_chunks(
        payload: &[u8],
        chunk_size: usize,
        start_block: usize,
    ) -> (Vec<u8>, MsfStreamLayout) {
        let bs = DEFAULT_BLOCK_SIZE as usize;
        let mut sink = Cursor::new(vec![0xa5; start_block * bs]);
        sink.set_position((start_block * bs) as u64);
        let mut writer = DefaultMsfStreamWriter::new(&mut sink);
        assert_eq!(writer.write(&[]).unwrap(), 0);
        let mut written = 0;
        for chunk in payload.chunks(chunk_size) {
            writer.write_all(chunk).unwrap();
            written += chunk.len();
            assert_eq!(writer.position() as usize, written);
            assert_eq!(writer.write(&[]).unwrap(), 0);
        }
        writer.flush().unwrap();
        let layout = writer.finish().unwrap();
        assert_eq!(sink.position(), sink.get_ref().len() as u64);
        (sink.into_inner(), layout)
    }

    #[test]
    fn writer_chunking_is_equivalent_and_reads_back() {
        let bs = DEFAULT_BLOCK_SIZE as usize;
        // The second start crosses an FPM pair without a multi-megabyte payload.
        for start_block in [3, bs] {
            for len in [0, 1, bs - 1, bs, bs + 1, 3 * bs + 17] {
                let payload = patterned_bytes(len);
                let (baseline, _) = write_in_chunks(&payload, usize::MAX, start_block);
                for chunk_size in [1, 7, bs - 1, bs, bs + 1] {
                    let (bytes, layout) = write_in_chunks(&payload, chunk_size, start_block);
                    assert_eq!(bytes, baseline, "len={len}, chunk_size={chunk_size}");

                    assert_eq!(layout.byte_size as usize, len);
                    assert_eq!(layout.blocks.len(), len.div_ceil(bs));

                    let skipped = if start_block == bs && len > bs { 2 } else { 0 };
                    assert_eq!(bytes.len(), (start_block + len.div_ceil(bs) + skipped) * bs);
                    assert!(bytes[..start_block * bs].iter().all(|&byte| byte == 0xa5));
                    if skipped != 0 {
                        assert!(
                            bytes[(bs + 1) * bs..(bs + 3) * bs]
                                .iter()
                                .all(|&byte| byte == 0xff)
                        );
                    }
                    if !len.is_multiple_of(bs) {
                        let padding = bs - len % bs;
                        assert!(bytes[bytes.len() - padding..].iter().all(|&byte| byte == 0));
                    }
                    let mut reader =
                        MsfStream::new(Cursor::new(bytes), &layout, DEFAULT_BLOCK_SIZE);
                    let mut decoded = Vec::new();
                    reader.read_to_end(&mut decoded).unwrap();
                    assert_eq!(decoded, payload);
                    assert_eq!(reader.stream_position().unwrap(), len as u64);
                }
            }
        }
    }

    #[test]
    fn reads_discontiguous_blocks_and_checks_seek_positions() {
        let layout = MsfStreamLayout::new(vec![BlockIndex(1), BlockIndex(3)], 6);
        let mut bytes = vec![0; 16];
        bytes[4..8].copy_from_slice(b"abcd");
        bytes[12..16].copy_from_slice(b"efgh");
        let mut stream = MsfStream::new(Cursor::new(bytes), &layout, 4);
        let mut decoded = Vec::new();
        stream.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, b"abcdef");
        assert_eq!(stream.stream_position().unwrap(), 6);
        assert_eq!(stream.seek(SeekFrom::End(-3)).unwrap(), 3);
        let mut pair = [0; 2];
        stream.read_exact(&mut pair).unwrap();
        assert_eq!(&pair, b"de");
        assert_eq!(stream.stream_position().unwrap(), 5);
        assert!(stream.seek(SeekFrom::Current(-6)).is_err());
        assert_eq!(stream.stream_position().unwrap(), 5);
        assert_eq!(stream.seek(SeekFrom::Start(u64::MAX)).unwrap(), u64::MAX);
        assert_eq!(stream.read(&mut pair).unwrap(), 0);
        assert!(stream.seek(SeekFrom::Current(1)).is_err());
        assert_eq!(stream.stream_position().unwrap(), u64::MAX);
    }

    #[test]
    fn missing_block_returns_error_and_empty_read_is_noop() {
        let layout = MsfStreamLayout::new(vec![], 1);
        let mut stream = MsfStream::new(Cursor::new(vec![]), &layout, 512);
        assert_eq!(stream.read(&mut []).unwrap(), 0);
        assert_eq!(
            stream.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert!(stream.seek(SeekFrom::Start(0)).is_err());
    }

    #[test]
    fn writer_finish_only_pads_partial_blocks() {
        for size in [0, 1, 4095, 4096, 4097] {
            let mut sink = Cursor::new(vec![0; 3 * 4096]);
            sink.set_position(3 * 4096);
            let mut writer = DefaultMsfStreamWriter::new(&mut sink);
            writer.write_all(&vec![0x42; size]).unwrap();
            let layout = writer.finish().unwrap();
            assert_eq!(layout.byte_size as usize, size);
            assert_eq!(layout.blocks.len(), size.div_ceil(4096));
            assert_eq!(
                sink.stream_position().unwrap(),
                ((3 + size.div_ceil(4096)) * 4096) as u64
            );
            assert!(
                sink.get_ref()[3 * 4096..3 * 4096 + size]
                    .iter()
                    .all(|&byte| byte == 0x42)
            );
            assert!(
                sink.get_ref()[3 * 4096 + size..]
                    .iter()
                    .all(|&byte| byte == 0)
            );
        }
    }

    #[test]
    fn seek_on_empty_stream_does_not_panic() {
        let layout = MsfStreamLayout::new(Vec::new(), 0);
        let mut inner = Cursor::new(Vec::<u8>::new());
        let mut stream = MsfStream::new(&mut inner, &layout, 512);

        assert_eq!(stream.seek(SeekFrom::Start(0)).unwrap(), 0);
        let mut buf = [0u8; 4];
        assert_eq!(stream.read(&mut buf).unwrap(), 0);
    }
}
