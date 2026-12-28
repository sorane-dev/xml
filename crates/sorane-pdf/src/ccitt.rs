// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency ITU-T T.6 (CCITT Group 4, `K < 0`) and T.4
//! (CCITT Group 3 1D, `K == 0`) 1-bit fax decoder for PDF `/CCITTFaxDecode`
//! Image XObjects.

/// Parameters extracted from a PDF `/DecodeParms` dictionary for `/CCITTFaxDecode`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CcittParams {
    pub k: i64,
    pub columns: usize,
    pub rows: usize,
    pub encoded_byte_align: bool,
    pub black_is_1: bool,
}

/// Decode a CCITT fax stream into packed 1-bit-per-pixel PNG-ready grayscale rows
/// (`bit 1 = white`, `bit 0 = black`, MSB first, row-aligned to whole bytes).
pub(crate) fn decode_ccitt_to_1bit(input: &[u8], params: CcittParams) -> Option<Vec<u8>> {
    if params.columns == 0 || params.columns > 16_384 || params.rows == 0 || params.rows > 16_384 {
        return None;
    }
    let cols = params.columns;
    let rows = params.rows;
    let row_bytes = cols.div_ceil(8);
    let mut out = vec![0u8; row_bytes.checked_mul(rows)?];

    let mut reader = BitReader::new(input);
    let mut ref_line = vec![0u8; cols]; // 0 = white, 1 = black
    let mut cur_line = vec![0u8; cols];

    for y in 0..rows {
        if params.encoded_byte_align && y > 0 {
            reader.align_byte();
        }
        cur_line.fill(0);

        if params.k < 0 {
            // ITU-T T.6 Group 4 2D coding
            if !decode_group4_line(&mut reader, &ref_line, &mut cur_line) {
                if y == 0 {
                    return None;
                }
                // Fill remaining lines as white if EOFB reached early
                pack_line(
                    &cur_line,
                    &mut out[y * row_bytes..(y + 1) * row_bytes],
                    params.black_is_1,
                );
                for rem_y in (y + 1)..rows {
                    let blank = vec![0u8; cols];
                    pack_line(
                        &blank,
                        &mut out[rem_y * row_bytes..(rem_y + 1) * row_bytes],
                        params.black_is_1,
                    );
                }
                return Some(out);
            }
            ref_line.copy_from_slice(&cur_line);
        } else {
            // ITU-T T.4 Group 3 1D coding (skip optional leading EOL)
            skip_eol_if_present(&mut reader);
            if !decode_1d_line(&mut reader, &mut cur_line) && y == 0 {
                return None;
            }
        }

        pack_line(
            &cur_line,
            &mut out[y * row_bytes..(y + 1) * row_bytes],
            params.black_is_1,
        );
    }

    Some(out)
}

fn pack_line(pixels: &[u8], dst: &mut [u8], black_is_1: bool) {
    // In 1-bit PNG grayscale, bit 1 = white (255), bit 0 = black (0).
    // In decoded `pixels`: 0 = white, 1 = black.
    // Standard PDF `/BlackIs1 false` maps decoded white -> white (PNG bit 1), black -> black (PNG bit 0).
    // When `/BlackIs1 true`, invert so 1-bits represent black as stored in the stream.
    for (x, &p) in pixels.iter().enumerate() {
        let is_white = if black_is_1 { p == 1 } else { p == 0 };
        if is_white {
            dst[x >> 3] |= 0x80u8 >> (x & 7);
        }
    }
}

fn decode_group4_line(reader: &mut BitReader<'_>, ref_line: &[u8], cur_line: &mut [u8]) -> bool {
    let cols = cur_line.len();
    let mut a0: isize = -1;
    let mut color: u8 = 0; // 0 = white, 1 = black

    while (a0 as usize) < cols || a0 < 0 {
        let start = if a0 < 0 { 0 } else { a0 as usize };
        if start >= cols {
            break;
        }
        let Some(mode) = read_2d_mode(reader) else {
            return false;
        };
        match mode {
            Mode2D::Eofb => return false,
            Mode2D::Pass => {
                let b1 = find_b1(ref_line, a0, color);
                let b2 = find_b2(ref_line, b1);
                let end = b2.min(cols);
                cur_line[start..end].fill(color);
                a0 = end as isize;
            }
            Mode2D::Horizontal => {
                let Some(run1) = read_run_length(reader, color) else {
                    return false;
                };
                let mid = start.saturating_add(run1).min(cols);
                cur_line[start..mid].fill(color);
                let Some(run2) = read_run_length(reader, 1 - color) else {
                    return false;
                };
                let end = mid.saturating_add(run2).min(cols);
                cur_line[mid..end].fill(1 - color);
                a0 = end as isize;
            }
            Mode2D::Vertical(delta) => {
                let b1 = find_b1(ref_line, a0, color);
                let a1 = (b1 as isize + delta).clamp(start as isize, cols as isize) as usize;
                cur_line[start..a1].fill(color);
                a0 = a1 as isize;
                color = 1 - color;
            }
        }
    }
    true
}

fn decode_1d_line(reader: &mut BitReader<'_>, cur_line: &mut [u8]) -> bool {
    let cols = cur_line.len();
    let mut pos = 0usize;
    let mut color = 0u8;
    while pos < cols {
        let Some(run) = read_run_length(reader, color) else {
            return false;
        };
        let end = pos.saturating_add(run).min(cols);
        cur_line[pos..end].fill(color);
        pos = end;
        color = 1 - color;
    }
    true
}

fn skip_eol_if_present(reader: &mut BitReader<'_>) {
    let saved = reader.bit_pos;
    let mut zeros = 0usize;
    while let Some(b) = reader.read_bit() {
        if b == 0 {
            zeros += 1;
            if zeros > 32 {
                reader.bit_pos = saved;
                return;
            }
        } else {
            if zeros >= 11 {
                return;
            }
            reader.bit_pos = saved;
            return;
        }
    }
    reader.bit_pos = saved;
}

fn find_b1(ref_line: &[u8], a0: isize, a0_color: u8) -> usize {
    let cols = ref_line.len();
    let mut i = if a0 < 0 { 0 } else { a0 as usize };
    if a0 >= 0 && i < cols && ref_line[i] != a0_color {
        while i < cols && ref_line[i] != a0_color {
            i += 1;
        }
    }
    while i < cols && ref_line[i] == a0_color {
        i += 1;
    }
    i
}

fn find_b2(ref_line: &[u8], b1: usize) -> usize {
    let cols = ref_line.len();
    if b1 >= cols {
        return cols;
    }
    let c = ref_line[b1];
    let mut i = b1 + 1;
    while i < cols && ref_line[i] == c {
        i += 1;
    }
    i
}

#[derive(Debug, Clone, Copy)]
enum Mode2D {
    Pass,
    Horizontal,
    Vertical(isize),
    Eofb,
}

fn read_2d_mode(reader: &mut BitReader<'_>) -> Option<Mode2D> {
    if reader.read_bit()? == 1 {
        return Some(Mode2D::Vertical(0));
    }
    if reader.read_bit()? == 1 {
        return Some(if reader.read_bit()? == 1 {
            Mode2D::Vertical(1)
        } else {
            Mode2D::Vertical(-1)
        });
    }
    if reader.read_bit()? == 1 {
        return Some(Mode2D::Horizontal);
    }
    if reader.read_bit()? == 1 {
        return Some(Mode2D::Pass);
    }
    if reader.read_bit()? == 1 {
        return Some(if reader.read_bit()? == 1 {
            Mode2D::Vertical(2)
        } else {
            Mode2D::Vertical(-2)
        });
    }
    if reader.read_bit()? == 1 {
        return Some(if reader.read_bit()? == 1 {
            Mode2D::Vertical(3)
        } else {
            Mode2D::Vertical(-3)
        });
    }
    // 000000... -> EOL / EOFB
    let mut zeros = 6usize;
    while let Some(b) = reader.read_bit() {
        if b == 0 {
            zeros += 1;
            if zeros > 32 {
                return Some(Mode2D::Eofb);
            }
        } else {
            return Some(Mode2D::Eofb);
        }
    }
    Some(Mode2D::Eofb)
}

fn read_run_length(reader: &mut BitReader<'_>, color: u8) -> Option<usize> {
    let mut total = 0usize;
    for _ in 0..32 {
        let len = if color == 0 {
            read_huffman(reader, WHITE_CODES)?
        } else {
            read_huffman(reader, BLACK_CODES)?
        };
        total = total.saturating_add(len as usize);
        if len < 64 {
            return Some(total);
        }
    }
    Some(total)
}

fn read_huffman(reader: &mut BitReader<'_>, table: &[(u16, u8, u16)]) -> Option<u16> {
    let mut code: u16 = 0;
    for bits in 1..=13u8 {
        let bit = reader.read_bit()?;
        code = (code << 1) | u16::from(bit);
        for &(pat, len, run) in table {
            if len == bits && pat == code {
                return Some(run);
            }
        }
    }
    None
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bit(&mut self) -> Option<u8> {
        let byte_idx = self.bit_pos >> 3;
        let bit_idx = 7 - (self.bit_pos & 7);
        let b = *self.data.get(byte_idx)?;
        self.bit_pos += 1;
        Some((b >> bit_idx) & 1)
    }

    fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos += 8 - rem;
        }
    }
}

// ITU-T Rec. T.4 Table 1/T.4 — White run-length codes: (code, bit_len, run_len)
const WHITE_CODES: &[(u16, u8, u16)] = &[
    // Terminating codes (0..63)
    (0b00110101, 8, 0),
    (0b000111, 6, 1),
    (0b0111, 4, 2),
    (0b1000, 4, 3),
    (0b1011, 4, 4),
    (0b1100, 4, 5),
    (0b1110, 4, 6),
    (0b1111, 4, 7),
    (0b10011, 5, 8),
    (0b10100, 5, 9),
    (0b00111, 5, 10),
    (0b01000, 5, 11),
    (0b001000, 6, 12),
    (0b000011, 6, 13),
    (0b110100, 6, 14),
    (0b110101, 6, 15),
    (0b101010, 6, 16),
    (0b101011, 6, 17),
    (0b0100111, 7, 18),
    (0b0001100, 7, 19),
    (0b0001000, 7, 20),
    (0b0010111, 7, 21),
    (0b0000011, 7, 22),
    (0b0000100, 7, 23),
    (0b0101000, 7, 24),
    (0b0101011, 7, 25),
    (0b0010011, 7, 26),
    (0b0100100, 7, 27),
    (0b0011000, 7, 28),
    (0b00000010, 8, 29),
    (0b00000011, 8, 30),
    (0b00011010, 8, 31),
    (0b00011011, 8, 32),
    (0b00010010, 8, 33),
    (0b00010011, 8, 34),
    (0b00010100, 8, 35),
    (0b00010101, 8, 36),
    (0b00010110, 8, 37),
    (0b00010111, 8, 38),
    (0b00101000, 8, 39),
    (0b00101001, 8, 40),
    (0b00101010, 8, 41),
    (0b00101011, 8, 42),
    (0b00101100, 8, 43),
    (0b00101101, 8, 44),
    (0b00000100, 8, 45),
    (0b00000101, 8, 46),
    (0b00001010, 8, 47),
    (0b00001011, 8, 48),
    (0b01010010, 8, 49),
    (0b01010011, 8, 50),
    (0b01010100, 8, 51),
    (0b01010101, 8, 52),
    (0b00100100, 8, 53),
    (0b00100101, 8, 54),
    (0b01011000, 8, 55),
    (0b01011001, 8, 56),
    (0b01011010, 8, 57),
    (0b01011011, 8, 58),
    (0b01001010, 8, 59),
    (0b01001011, 8, 60),
    (0b00110010, 8, 61),
    (0b00110011, 8, 62),
    (0b00110100, 8, 63),
    // Make-up codes (64..1728)
    (0b11011, 5, 64),
    (0b10010, 5, 128),
    (0b010111, 6, 192),
    (0b0110111, 7, 256),
    (0b00110110, 8, 320),
    (0b00110111, 8, 384),
    (0b01100100, 8, 448),
    (0b01100101, 8, 512),
    (0b01101000, 8, 576),
    (0b01100111, 8, 640),
    (0b011001100, 9, 704),
    (0b011001101, 9, 768),
    (0b011010010, 9, 832),
    (0b011010011, 9, 896),
    (0b011010100, 9, 960),
    (0b011010101, 9, 1024),
    (0b011010110, 9, 1088),
    (0b011010111, 9, 1152),
    (0b011011000, 9, 1216),
    (0b011011001, 9, 1280),
    (0b011011010, 9, 1344),
    (0b011011011, 9, 1408),
    (0b010011000, 9, 1472),
    (0b010011001, 9, 1536),
    (0b010011010, 9, 1600),
    (0b011000, 6, 1664),
    (0b010011011, 9, 1728),
    // Extended make-up codes (shared)
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];

// ITU-T Rec. T.4 Table 1/T.4 — Black run-length codes: (code, bit_len, run_len)
const BLACK_CODES: &[(u16, u8, u16)] = &[
    // Terminating codes (0..63)
    (0b0000110111, 10, 0),
    (0b010, 3, 1),
    (0b11, 2, 2),
    (0b10, 2, 3),
    (0b011, 3, 4),
    (0b0011, 4, 5),
    (0b0010, 4, 6),
    (0b00011, 5, 7),
    (0b000101, 6, 8),
    (0b000100, 6, 9),
    (0b0000100, 7, 10),
    (0b0000101, 7, 11),
    (0b0000111, 7, 12),
    (0b00000100, 8, 13),
    (0b00000111, 8, 14),
    (0b000011000, 9, 15),
    (0b0000010111, 10, 16),
    (0b0000011000, 10, 17),
    (0b0000001000, 10, 18),
    (0b00001100111, 11, 19),
    (0b00001101000, 11, 20),
    (0b00001101100, 11, 21),
    (0b00000110111, 11, 22),
    (0b00000101000, 11, 23),
    (0b00000010111, 11, 24),
    (0b00000011000, 11, 25),
    (0b000011001010, 12, 26),
    (0b000011001011, 12, 27),
    (0b000011001100, 12, 28),
    (0b000011001101, 12, 29),
    (0b000001101000, 12, 30),
    (0b000001101001, 12, 31),
    (0b000001101010, 12, 32),
    (0b000001101011, 12, 33),
    (0b000011010010, 12, 34),
    (0b000011010011, 12, 35),
    (0b000011010100, 12, 36),
    (0b000011010101, 12, 37),
    (0b000011010110, 12, 38),
    (0b000011010111, 12, 39),
    (0b000001101100, 12, 40),
    (0b000001101101, 12, 41),
    (0b000011011010, 12, 42),
    (0b000011011011, 12, 43),
    (0b000001010100, 12, 44),
    (0b000001010101, 12, 45),
    (0b000001010110, 12, 46),
    (0b000001010111, 12, 47),
    (0b000001100100, 12, 48),
    (0b000001100101, 12, 49),
    (0b000001010010, 12, 50),
    (0b000001010011, 12, 51),
    (0b000000100100, 12, 52),
    (0b000000110111, 12, 53),
    (0b000000111000, 12, 54),
    (0b000000100111, 12, 55),
    (0b000000101000, 12, 56),
    (0b000001011000, 12, 57),
    (0b000001011001, 12, 58),
    (0b000000101011, 12, 59),
    (0b000000101100, 12, 60),
    (0b000001011010, 12, 61),
    (0b000001100110, 12, 62),
    (0b000001100111, 12, 63),
    // Make-up codes (64..1728)
    (0b0000001111, 10, 64),
    (0b000011001000, 12, 128),
    (0b000011001001, 12, 192),
    (0b000001011011, 12, 256),
    (0b000000110011, 12, 320),
    (0b000000110100, 12, 384),
    (0b000000110101, 12, 448),
    (0b0000001101100, 13, 512),
    (0b0000001101101, 13, 576),
    (0b0000001001010, 13, 640),
    (0b0000001001011, 13, 704),
    (0b0000001001100, 13, 768),
    (0b0000001001101, 13, 832),
    (0b0000001110010, 13, 896),
    (0b0000001110011, 13, 960),
    (0b0000001110100, 13, 1024),
    (0b0000001110101, 13, 1088),
    (0b0000001110110, 13, 1152),
    (0b0000001110111, 13, 1216),
    (0b0000001010010, 13, 1280),
    (0b0000001010011, 13, 1344),
    (0b0000001010100, 13, 1408),
    (0b0000001010101, 13, 1472),
    (0b0000001011010, 13, 1536),
    (0b0000001011011, 13, 1600),
    (0b0000001100100, 13, 1664),
    (0b0000001100101, 13, 1728),
    // Extended make-up codes (shared)
    (0b00000001000, 11, 1792),
    (0b00000001100, 11, 1856),
    (0b00000001101, 11, 1920),
    (0b000000010010, 12, 1984),
    (0b000000010011, 12, 2048),
    (0b000000010100, 12, 2112),
    (0b000000010101, 12, 2176),
    (0b000000010110, 12, 2240),
    (0b000000010111, 12, 2304),
    (0b000000011100, 12, 2368),
    (0b000000011101, 12, 2432),
    (0b000000011110, 12, 2496),
    (0b000000011111, 12, 2560),
];
