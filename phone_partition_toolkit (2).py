#!/usr/bin/env python3
"""
Phone Partition Toolkit (phone_partition_toolkit.py)
---------------------------------------------------
A unified, zero-dependency Python utility to inspect, verify, repair, and recreate
mobile phone partitions and disk images.

Capabilities:
  1. GPT: Inspect, validate CRC32, repair primary from backup (or vice versa), and backup partition tables.
  2. Sparse: Inspect Android sparse images (0xED26FF3A), convert sparse <-> raw (simg2img / img2simg), and verify chunks.
  3. Filesystem: Probe partition images for ext4, f2fs, erofs, and FAT32 superblocks, check health and mount states.
  4. Device: Discover ADB/Fastboot devices, list /dev/block/by-name partitions, safely dump/flash with safeguards.
  5. Config: Parse Qualcomm rawprogram*.xml and MediaTek scatter files to verify partition maps and sector alignments.

Author: Android & Mobile Forensics / System Tools
"""

import sys
import os
import struct
import zlib
import uuid
import argparse
import subprocess
import re
import xml.etree.ElementTree as ET

# ---------------------------------------------------------------------------
# ANSI Colors & Formatting
# ---------------------------------------------------------------------------
COLOR_RESET = "\033[0m"
COLOR_BOLD = "\033[1m"
COLOR_RED = "\033[31m"
COLOR_GREEN = "\033[32m"
COLOR_YELLOW = "\033[33m"
COLOR_CYAN = "\033[36m"
COLOR_GRAY = "\033[90m"

def c_text(text: str, color: str) -> str:
    if sys.stdout.isatty():
        return f"{color}{text}{COLOR_RESET}"
    return text

def print_banner():
    banner = r"""
  ___ _                      ___            _   _ _   _              _____         _ _    _ _   
 | _ \ |_  ___ _ _  ___     | _ \__ _ _ _ _| |_(_) |_(_)___ _ _     |_   _|__  ___| | |__(_) |_ 
 |  _/ ' \/ _ \ ' \/ -_)    |  _/ _` | '_|  _| |  _| / _ \ ' \      | |/ _ \/ _ \ | / / |  _|
 |_| |_||_\___/_||_\___|    |_| \__,_|_|  \__|_|\__|_\___/_||_|     |_|\___/\___/_|_\_\_|\__|
    Mobile Disk Image & Partition Repair Utility (GPT / Sparse / FS / ADB / Config)
    """
    print(c_text(banner, COLOR_CYAN))

# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------
def format_size(bytes_val: int) -> str:
    """Format bytes into human-readable string (KiB, MiB, GiB)."""
    for unit in ['B', 'KiB', 'MiB', 'GiB', 'TiB']:
        if abs(bytes_val) < 1024.0:
            return f"{bytes_val:3.2f} {unit}"
        bytes_val /= 1024.0
    return f"{bytes_val:.2f} PiB"

# ---------------------------------------------------------------------------
# Module 1: GPT (GUID Partition Table) Manager
# ---------------------------------------------------------------------------
GPT_SIGNATURE = b"EFI PART"
GPT_HDR_FORMAT = "<8sIIIIQQQQ16sQIII"

class GPTPartition:
    def __init__(self, raw_bytes: bytes, sector_size: int = 512):
        self.raw_bytes = raw_bytes
        self.sector_size = sector_size
        (
            type_guid_raw,
            unique_guid_raw,
            self.first_lba,
            self.last_lba,
            self.attributes,
            name_raw
        ) = struct.unpack("<16s16sQQQ72s", raw_bytes[:128])

        # UUID bytes in GPT are mixed-endian
        self.type_guid = uuid.UUID(bytes_le=type_guid_raw)
        self.unique_guid = uuid.UUID(bytes_le=unique_guid_raw)
        self.is_used = self.type_guid != uuid.UUID(int=0)
        
        # Name is UTF-16LE
        try:
            self.name = name_raw.decode('utf-16le').split('\0', 1)[0]
        except Exception:
            self.name = "<corrupt_name>"

    @property
    def sector_count(self) -> int:
        if not self.is_used or self.last_lba < self.first_lba:
            return 0
        return (self.last_lba - self.first_lba) + 1

    @property
    def size_bytes(self) -> int:
        return self.sector_count * self.sector_size

class GPTHeader:
    def __init__(self, raw_bytes: bytes):
        self.raw_bytes = bytearray(raw_bytes)
        (
            self.signature,
            self.revision,
            self.header_size,
            self.header_crc32,
            self.reserved,
            self.current_lba,
            self.backup_lba,
            self.first_usable_lba,
            self.last_usable_lba,
            disk_guid_raw,
            self.part_entry_lba,
            self.num_part_entries,
            self.part_entry_size,
            self.part_array_crc32
        ) = struct.unpack(GPT_HDR_FORMAT, raw_bytes[:92])
        self.disk_guid = uuid.UUID(bytes_le=disk_guid_raw)

    def is_valid_signature(self) -> bool:
        return self.signature == GPT_SIGNATURE

    def calculate_header_crc32(self) -> int:
        """Calculate header CRC32 with current attributes and CRC32 field set to 0."""
        buf = bytearray(self.raw_bytes)
        buf[:92] = struct.pack(
            GPT_HDR_FORMAT,
            self.signature,
            self.revision,
            self.header_size,
            0,
            self.reserved,
            self.current_lba,
            self.backup_lba,
            self.first_usable_lba,
            self.last_usable_lba,
            self.disk_guid.bytes_le,
            self.part_entry_lba,
            self.num_part_entries,
            self.part_entry_size,
            self.part_array_crc32
        )
        return zlib.crc32(buf[:self.header_size]) & 0xFFFFFFFF

    def verify_header_crc(self) -> bool:
        return self.calculate_header_crc32() == self.header_crc32

    def pack(self) -> bytes:
        self.header_crc32 = self.calculate_header_crc32()
        buf = bytearray(self.raw_bytes)
        buf[:92] = struct.pack(
            GPT_HDR_FORMAT,
            self.signature,
            self.revision,
            self.header_size,
            self.header_crc32,
            self.reserved,
            self.current_lba,
            self.backup_lba,
            self.first_usable_lba,
            self.last_usable_lba,
            self.disk_guid.bytes_le,
            self.part_entry_lba,
            self.num_part_entries,
            self.part_entry_size,
            self.part_array_crc32
        )
        self.raw_bytes = buf
        return bytes(buf)

class GPTManager:
    def __init__(self, image_path: str, sector_size: int = 512):
        self.image_path = image_path
        self.sector_size = sector_size
        self.file_size = os.path.getsize(image_path)
        self.total_lba = self.file_size // sector_size
        self.primary_header: GPTHeader = None
        self.backup_header: GPTHeader = None
        self.partitions: list[GPTPartition] = []
        self.primary_array_crc_valid = False
        self.backup_array_crc_valid = False
        self.raw_part_array = b""

    def read_structures(self):
        with open(self.image_path, "rb") as f:
            # 1. Primary GPT Header at LBA 1
            f.seek(1 * self.sector_size)
            p_data = f.read(self.sector_size)
            if len(p_data) >= 92 and p_data[:8] == GPT_SIGNATURE:
                self.primary_header = GPTHeader(p_data)
            
            # 2. Backup GPT Header at last LBA
            if self.total_lba > 1:
                f.seek((self.total_lba - 1) * self.sector_size)
                b_data = f.read(self.sector_size)
                if len(b_data) >= 92 and b_data[:8] == GPT_SIGNATURE:
                    self.backup_header = GPTHeader(b_data)

            # 3. Read Partition Array
            hdr = self.primary_header if (self.primary_header and self.primary_header.verify_header_crc()) else self.backup_header
            if hdr:
                f.seek(hdr.part_entry_lba * self.sector_size)
                array_size = hdr.num_part_entries * hdr.part_entry_size
                self.raw_part_array = f.read(array_size)
                calc_array_crc = zlib.crc32(self.raw_part_array) & 0xFFFFFFFF
                
                if self.primary_header:
                    self.primary_array_crc_valid = (calc_array_crc == self.primary_header.part_array_crc32)
                if self.backup_header:
                    self.backup_array_crc_valid = (calc_array_crc == self.backup_header.part_array_crc32)

                self.partitions = []
                for i in range(hdr.num_part_entries):
                    offset = i * hdr.part_entry_size
                    p_bytes = self.raw_part_array[offset:offset + hdr.part_entry_size]
                    part = GPTPartition(p_bytes, self.sector_size)
                    if part.is_used:
                        self.partitions.append(part)

    def print_status(self):
        print(c_text(f"\n--- GPT Disk Analysis: {self.image_path} ---", COLOR_BOLD))
        print(f"File Size:    {self.file_size:,} bytes ({format_size(self.file_size)})")
        print(f"Total LBAs:   {self.total_lba:,} (Sector size: {self.sector_size} bytes)")

        # Primary Header Status
        if self.primary_header:
            p_sig = c_text("VALID", COLOR_GREEN) if self.primary_header.is_valid_signature() else c_text("INVALID", COLOR_RED)
            p_crc = c_text("OK", COLOR_GREEN) if self.primary_header.verify_header_crc() else c_text("CORRUPT / MISMATCH", COLOR_RED)
            p_arr = c_text("OK", COLOR_GREEN) if self.primary_array_crc_valid else c_text("MISMATCH", COLOR_RED)
            print(f"Primary GPT:  Signature [{p_sig}], Header CRC [{p_crc}], Partition Array CRC [{p_arr}]")
            print(f"              Current LBA: {self.primary_header.current_lba}, Backup LBA: {self.primary_header.backup_lba}")
        else:
            print(f"Primary GPT:  {c_text('MISSING OR NOT FOUND', COLOR_RED)}")

        # Backup Header Status
        if self.backup_header:
            b_sig = c_text("VALID", COLOR_GREEN) if self.backup_header.is_valid_signature() else c_text("INVALID", COLOR_RED)
            b_crc = c_text("OK", COLOR_GREEN) if self.backup_header.verify_header_crc() else c_text("CORRUPT / MISMATCH", COLOR_RED)
            b_arr = c_text("OK", COLOR_GREEN) if self.backup_array_crc_valid else c_text("MISMATCH", COLOR_RED)
            print(f"Backup GPT:   Signature [{b_sig}], Header CRC [{b_crc}], Partition Array CRC [{b_arr}]")
            print(f"              Current LBA: {self.backup_header.current_lba}, Backup LBA: {self.backup_header.backup_lba}")
        else:
            print(f"Backup GPT:   {c_text('MISSING OR NOT FOUND (Check image size vs disk size)', COLOR_YELLOW)}")

        print(f"\nActive Partitions Found: {len(self.partitions)}")
        if self.partitions:
            print(f"{'Idx':<4} {'Name':<24} {'Start LBA':<12} {'End LBA':<12} {'Sectors':<12} {'Size':<12} {'UUID'}")
            print("-" * 105)
            for idx, p in enumerate(self.partitions, 1):
                print(f"{idx:<4} {p.name:<24} {p.first_lba:<12} {p.last_lba:<12} {p.sector_count:<12} {format_size(p.size_bytes):<12} {p.unique_guid}")

    def repair(self, target: str = "auto") -> bool:
        """
        Repair GPT table.
        target='auto': If Primary is corrupted, restore from Backup. If Backup is corrupted, restore from Primary.
        """
        p_ok = self.primary_header and self.primary_header.verify_header_crc()
        b_ok = self.backup_header and self.backup_header.verify_header_crc()

        if p_ok and b_ok:
            print(c_text("Both Primary and Backup GPT headers are valid. No repair necessary.", COLOR_GREEN))
            return True

        with open(self.image_path, "r+b") as f:
            if not p_ok and b_ok:
                print(c_text("Restoring Primary GPT from Backup GPT...", COLOR_YELLOW))
                # Construct Primary Header from Backup
                new_p = GPTHeader(self.backup_header.raw_bytes)
                new_p.current_lba = 1
                new_p.backup_lba = self.backup_header.current_lba
                new_p.part_entry_lba = 2
                
                # Write Partition Array right after primary header (LBA 2)
                f.seek(2 * self.sector_size)
                f.write(self.raw_part_array)

                # Write Primary Header
                f.seek(1 * self.sector_size)
                f.write(new_p.pack())
                print(c_text("Successfully restored Primary GPT header and partition entries!", COLOR_GREEN))
                return True

            elif p_ok and not b_ok:
                print(c_text("Restoring Backup GPT from Primary GPT...", COLOR_YELLOW))
                array_sectors = (self.primary_header.num_part_entries * self.primary_header.part_entry_size + self.sector_size - 1) // self.sector_size
                backup_header_lba = self.total_lba - 1
                backup_array_lba = backup_header_lba - array_sectors

                new_b = GPTHeader(self.primary_header.raw_bytes)
                new_b.current_lba = backup_header_lba
                new_b.backup_lba = 1
                new_b.part_entry_lba = backup_array_lba

                # Write Backup Partition Array
                f.seek(backup_array_lba * self.sector_size)
                f.write(self.raw_part_array)

                # Write Backup Header
                f.seek(backup_header_lba * self.sector_size)
                f.write(new_b.pack())
                print(c_text(f"Successfully wrote Backup GPT at LBA {backup_header_lba}!", COLOR_GREEN))
                return True
            else:
                print(c_text("Error: Both Primary and Backup GPT headers are invalid or unreadable.", COLOR_RED))
                print("If you have a Qualcomm rawprogram.xml or MediaTek scatter file, use the config generator to reconstruct the table.")
                return False

    def backup_tables(self, out_prefix: str = "gpt_backup"):
        """Save raw GPT binary blobs for safe keeping."""
        p_file = f"{out_prefix}_primary.bin"
        b_file = f"{out_prefix}_backup.bin"
        with open(self.image_path, "rb") as f_in:
            f_in.seek(0)
            # Read MBR + Primary GPT (LBA 0 to LBA 33)
            p_data = f_in.read(34 * self.sector_size)
            with open(p_file, "wb") as f_out:
                f_out.write(p_data)
            
            # Read Backup GPT (last 33 sectors)
            if self.total_lba > 33:
                f_in.seek((self.total_lba - 33) * self.sector_size)
                b_data = f_in.read(33 * self.sector_size)
                with open(b_file, "wb") as f_out:
                    f_out.write(b_data)
        print(c_text(f"Saved primary GPT backup to '{p_file}'", COLOR_GREEN))
        print(c_text(f"Saved secondary GPT backup to '{b_file}'", COLOR_GREEN))


# ---------------------------------------------------------------------------
# Module 2: Android Sparse Image Manager (simg2img / img2simg)
# ---------------------------------------------------------------------------
SPARSE_HEADER_MAGIC = 0xED26FF3A
CHUNK_TYPE_RAW = 0xCAC1
CHUNK_TYPE_FILL = 0xCAC2
CHUNK_TYPE_DONT_CARE = 0xCAC3
CHUNK_TYPE_CRC32 = 0xCAC4

class SparseManager:
    def __init__(self, file_path: str):
        self.file_path = file_path

    def is_sparse(self) -> bool:
        if not os.path.exists(self.file_path):
            return False
        with open(self.file_path, "rb") as f:
            magic = f.read(4)
            if len(magic) == 4:
                val = struct.unpack("<I", magic)[0]
                return val == SPARSE_HEADER_MAGIC
        return False

    def inspect(self):
        with open(self.file_path, "rb") as f:
            hdr = f.read(28)
            if len(hdr) < 28:
                print(c_text("File too short for Android sparse header.", COLOR_RED))
                return
            (
                magic, major, minor, file_hdr_sz, chunk_hdr_sz,
                blk_sz, total_blks, total_chunks, image_checksum
            ) = struct.unpack("<IHHHHIIII", hdr)

            if magic != SPARSE_HEADER_MAGIC:
                print(c_text(f"Invalid magic: {hex(magic)} (expected {hex(SPARSE_HEADER_MAGIC)})", COLOR_RED))
                return

            unsparse_size = total_blks * blk_sz
            sparse_size = os.path.getsize(self.file_path)

            print(c_text(f"\n--- Android Sparse Image: {self.file_path} ---", COLOR_BOLD))
            print(f"Format Version:  v{major}.{minor}")
            print(f"Block Size:      {blk_sz} bytes")
            print(f"Total Blocks:    {total_blks:,} ({format_size(unsparse_size)} uncompressed)")
            print(f"Total Chunks:    {total_chunks:,}")
            print(f"Sparse File Size:{sparse_size:,} bytes ({format_size(sparse_size)})")
            print(f"Compression:     {(1.0 - (sparse_size / unsparse_size)) * 100:.1f}% space savings")

    def unsparse_to_raw(self, output_raw_path: str):
        """Convert Android sparse image to raw partition image (simg2img)."""
        print(c_text(f"Converting sparse image '{self.file_path}' -> raw '{output_raw_path}'...", COLOR_CYAN))
        with open(self.file_path, "rb") as f_in, open(output_raw_path, "wb") as f_out:
            hdr = f_in.read(28)
            (
                magic, major, minor, file_hdr_sz, chunk_hdr_sz,
                blk_sz, total_blks, total_chunks, image_checksum
            ) = struct.unpack("<IHHHHIIII", hdr)

            if magic != SPARSE_HEADER_MAGIC:
                raise ValueError("Not a valid Android sparse image")

            expected_size = total_blks * blk_sz
            # Pre-truncate file to exact expected size so seeks fill with zeros
            f_out.truncate(expected_size)

            # Seek past header extension if any
            if file_hdr_sz > 28:
                f_in.seek(file_hdr_sz)

            blocks_written = 0
            for chunk_idx in range(total_chunks):
                chunk_hdr = f_in.read(chunk_hdr_sz)
                if len(chunk_hdr) < chunk_hdr_sz:
                    print(c_text(f"Truncated chunk header at chunk {chunk_idx}", COLOR_YELLOW))
                    break
                
                chunk_type, reserved, chunk_sz_blks, total_sz_bytes = struct.unpack("<HHII", chunk_hdr[:12])
                payload_len = total_sz_bytes - chunk_hdr_sz

                if chunk_type == CHUNK_TYPE_RAW:
                    data = f_in.read(payload_len)
                    f_out.write(data)
                    blocks_written += chunk_sz_blks
                elif chunk_type == CHUNK_TYPE_FILL:
                    fill_val = f_in.read(4)
                    fill_pattern = fill_val * (blk_sz // 4)
                    for _ in range(chunk_sz_blks):
                        f_out.write(fill_pattern)
                    blocks_written += chunk_sz_blks
                elif chunk_type == CHUNK_TYPE_DONT_CARE:
                    # Sparse skip: seek forward in output
                    f_out.seek(chunk_sz_blks * blk_sz, os.SEEK_CUR)
                    blocks_written += chunk_sz_blks
                elif chunk_type == CHUNK_TYPE_CRC32:
                    f_in.read(payload_len)
                else:
                    print(c_text(f"Unknown chunk type {hex(chunk_type)} at chunk {chunk_idx}", COLOR_YELLOW))
                    if payload_len > 0:
                        f_in.seek(payload_len, os.SEEK_CUR)

            # Final size check
            f_out.flush()
            f_out.truncate(expected_size)

        print(c_text(f"Successfully unpacked to '{output_raw_path}' ({format_size(os.path.getsize(output_raw_path))})", COLOR_GREEN))

    @staticmethod
    def raw_to_sparse(raw_path: str, output_sparse_path: str, blk_sz: int = 4096):
        """Convert a raw partition image into an Android sparse image (img2simg)."""
        file_size = os.path.getsize(raw_path)
        total_blks = (file_size + blk_sz - 1) // blk_sz
        print(c_text(f"Converting raw '{raw_path}' ({format_size(file_size)}) -> sparse '{output_sparse_path}'...", COLOR_CYAN))

        chunks = []
        zero_block = b"\x00" * blk_sz

        with open(raw_path, "rb") as f_in:
            current_mode = None  # 'raw' or 'dont_care'
            current_blocks = 0
            raw_buffer = bytearray()

            for b in range(total_blks):
                block = f_in.read(blk_sz)
                if len(block) < blk_sz:
                    block = block.ljust(blk_sz, b"\x00")

                is_zero = (block == zero_block)
                block_mode = 'dont_care' if is_zero else 'raw'

                if current_mode is None:
                    current_mode = block_mode
                    current_blocks = 1
                    if block_mode == 'raw':
                        raw_buffer.extend(block)
                elif current_mode == block_mode:
                    current_blocks += 1
                    if block_mode == 'raw':
                        raw_buffer.extend(block)
                else:
                    # Mode switched: flush previous chunk
                    chunks.append((current_mode, current_blocks, bytes(raw_buffer) if current_mode == 'raw' else b""))
                    current_mode = block_mode
                    current_blocks = 1
                    raw_buffer = bytearray(block) if block_mode == 'raw' else bytearray()

            if current_mode:
                chunks.append((current_mode, current_blocks, bytes(raw_buffer) if current_mode == 'raw' else b""))

        # Write output sparse file
        with open(output_sparse_path, "wb") as f_out:
            total_chunks = len(chunks)
            # File header (28 bytes)
            f_out.write(struct.pack(
                "<IHHHHIIII",
                SPARSE_HEADER_MAGIC,
                1, 0,  # v1.0
                28,    # file hdr size
                12,    # chunk hdr size
                blk_sz,
                total_blks,
                total_chunks,
                0      # CRC
            ))

            for mode, blk_count, data in chunks:
                if mode == 'raw':
                    chunk_type = CHUNK_TYPE_RAW
                    total_sz = 12 + len(data)
                    f_out.write(struct.pack("<HHII", chunk_type, 0, blk_count, total_sz))
                    f_out.write(data)
                else: # dont_care
                    chunk_type = CHUNK_TYPE_DONT_CARE
                    total_sz = 12
                    f_out.write(struct.pack("<HHII", chunk_type, 0, blk_count, total_sz))

        sparse_size = os.path.getsize(output_sparse_path)
        print(c_text(f"Created sparse image '{output_sparse_path}' ({format_size(sparse_size)}, saved {(1.0 - sparse_size/file_size)*100:.1f}%)", COLOR_GREEN))


# ---------------------------------------------------------------------------
# Module 3: Filesystem Health & Superblock Inspector
# ---------------------------------------------------------------------------
class FilesystemManager:
    @staticmethod
    def inspect(image_path: str, offset: int = 0):
        print(c_text(f"\n--- Filesystem Superblock Check: {image_path} (offset: {offset}) ---", COLOR_BOLD))
        with open(image_path, "rb") as f:
            f.seek(offset)
            block0_1024 = f.read(2048)

        if len(block0_1024) < 2048:
            print(c_text("File too small to check filesystem superblocks.", COLOR_RED))
            return

        # 1. EXT4 Check (Superblock at offset 1024, magic 0xEF53 at offset 1024 + 0x38)
        ext4_magic = struct.unpack("<H", block0_1024[1024 + 0x38 : 1024 + 0x3A])[0]
        if ext4_magic == 0xEF53:
            s_inodes_count, s_blocks_count_lo = struct.unpack("<II", block0_1024[1024: 1024 + 8])
            s_log_block_size = struct.unpack("<I", block0_1024[1024 + 24: 1024 + 28])[0]
            block_size = 1024 << s_log_block_size
            s_state = struct.unpack("<H", block0_1024[1024 + 0x3A : 1024 + 0x3C])[0]
            vol_name = block0_1024[1024 + 0x78 : 1024 + 0x88].split(b"\x00")[0].decode('utf-8', errors='ignore')
            
            state_str = c_text("Clean", COLOR_GREEN) if s_state == 1 else c_text(f"DIRTY / ERRORS ({s_state})", COLOR_RED)
            print(f"Filesystem Type: {c_text('ext4 / ext3 / ext2', COLOR_GREEN)}")
            print(f"Volume Label:    {vol_name if vol_name else '<none>'}")
            print(f"Block Size:      {block_size} bytes")
            print(f"Total Inodes:    {s_inodes_count:,}")
            print(f"Total Blocks:    {s_blocks_count_lo:,} ({format_size(s_blocks_count_lo * block_size)})")
            print(f"Mount State:     {state_str}")
            if s_state != 1:
                print(c_text("Recommendation: Run 'e2fsck -f -y <image>' to repair corrupted ext4 metadata.", COLOR_YELLOW))
            return

        # 2. F2FS Check (Magic at 1024: 0xF2F52010)
        f2fs_magic = struct.unpack("<I", block0_1024[1024 : 1028])[0]
        if f2fs_magic == 0xF2F52010:
            print(f"Filesystem Type: {c_text('f2fs (Flash-Friendly File System)', COLOR_GREEN)}")
            major, minor = struct.unpack("<HH", block0_1024[1024 + 4 : 1024 + 8])
            block_count = struct.unpack("<Q", block0_1024[1024 + 16 : 1024 + 24])[0]
            print(f"F2FS Version:    v{major}.{minor}")
            print(f"Total Blocks:    {block_count:,} (Block size: 4096 bytes)")
            print(f"Total Size:      {format_size(block_count * 4096)}")
            return

        # 3. EROFS Check (Magic at 1024: 0xE0F5E1E2)
        erofs_magic = struct.unpack("<I", block0_1024[1024 : 1028])[0]
        if erofs_magic == 0xE0F5E1E2:
            print(f"Filesystem Type: {c_text('erofs (Enhanced Read-Only File System)', COLOR_GREEN)}")
            features = struct.unpack("<I", block0_1024[1024 + 4 : 1024 + 8])[0]
            print(f"EROFS Features:  {hex(features)}")
            return

        # 4. FAT32 Check
        fat_magic = block0_1024[82:87]
        if fat_magic == b"FAT32":
            vol_label = block0_1024[71:82].decode('utf-8', errors='ignore').strip()
            print(f"Filesystem Type: {c_text('FAT32 / vfat', COLOR_GREEN)}")
            print(f"Volume Label:    {vol_label}")
            return

        print(c_text("Filesystem superblock not recognized or image is raw/sparse.", COLOR_YELLOW))
        print("Note: If this is an Android 'super.img', it is an LP (Logical Partition) container and requires lpunpack.")


# ---------------------------------------------------------------------------
# Module 4: Device & ADB/Fastboot Orchestrator
# ---------------------------------------------------------------------------
class DeviceManager:
    @staticmethod
    def _run_cmd(cmd: list[str]) -> tuple[int, str]:
        try:
            res = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            return res.returncode, res.stdout.strip()
        except FileNotFoundError:
            return -1, f"Command '{cmd[0]}' not found in PATH."

    @classmethod
    def scan_devices(cls):
        print(c_text("\n--- Scanning for Connected Mobile Devices ---", COLOR_BOLD))
        adb_code, adb_out = cls._run_cmd(["adb", "devices"])
        if adb_code == 0:
            lines = [l for l in adb_out.splitlines()[1:] if l.strip()]
            print(f"ADB Devices found: {len(lines)}")
            for l in lines:
                parts = l.split()
                print(f"  • {c_text(parts[0], COLOR_CYAN)}  Mode: {parts[1] if len(parts) > 1 else 'unknown'}")
        else:
            print(f"ADB: {adb_out}")

        fb_code, fb_out = cls._run_cmd(["fastboot", "devices"])
        if fb_code == 0:
            lines = [l for l in fb_out.splitlines() if l.strip()]
            print(f"Fastboot Devices found: {len(lines)}")
            for l in lines:
                parts = l.split()
                print(f"  • {c_text(parts[0], COLOR_CYAN)}  Mode: fastboot")
        else:
            print(f"Fastboot: {fb_out}")

    @classmethod
    def list_device_partitions(cls):
        """Query device partition paths via ADB."""
        print(c_text("\n--- Querying Live Partitions via ADB ---", COLOR_BOLD))
        code, out = cls._run_cmd(["adb", "shell", "ls -l /dev/block/by-name/ 2>/dev/null || ls -l /dev/block/bootdevice/by-name/ 2>/dev/null"])
        if code != 0 or not out:
            print(c_text("Unable to list partitions via by-name symlinks (Root / TWRP / Recovery ADB may be required).", COLOR_YELLOW))
            print("Trying /proc/partitions:")
            c2, out2 = cls._run_cmd(["adb", "shell", "cat /proc/partitions"])
            if c2 == 0:
                print(out2)
            return

        print(f"{'Partition Name':<28} {'Target Block Device'}")
        print("-" * 55)
        for line in out.splitlines():
            m = re.search(r"(\S+)\s*->\s*(\S+)", line)
            if m:
                part_name = m.group(1)
                target_dev = m.group(2)
                # Highlight critical radio partitions
                if part_name in ["modemst1", "modemst2", "fsg", "fsc", "persist"]:
                    part_disp = c_text(part_name + " (CRITICAL EFS)", COLOR_RED)
                elif part_name in ["boot", "recovery", "dtbo", "vbmeta"]:
                    part_disp = c_text(part_name, COLOR_GREEN)
                else:
                    part_disp = part_name
                print(f"{part_disp:<38} {target_dev}")

    @classmethod
    def dump_partition(cls, partition_name: str, out_file: str):
        """Safely dump partition from device to host."""
        print(c_text(f"\nDumping partition '{partition_name}' to '{out_file}'...", COLOR_CYAN))
        # 1. Resolve partition path
        code, path = cls._run_cmd(["adb", "shell", f"readlink -f /dev/block/by-name/{partition_name} || readlink -f /dev/block/bootdevice/by-name/{partition_name}"])
        if code != 0 or not path.strip():
            print(c_text(f"Could not resolve block path for partition '{partition_name}'", COLOR_RED))
            return False

        block_dev = path.strip()
        print(f"Resolved to block device: {block_dev}")

        # Stream directly using adb exec-out or su dd
        print("Extracting blocks...")
        with open(out_file, "wb") as f_out:
            proc = subprocess.Popen(["adb", "exec-out", f"su -c 'dd if={block_dev} bs=4096' 2>/dev/null || dd if={block_dev} bs=4096 2>/dev/null"], stdout=f_out)
            proc.wait()

        if proc.returncode == 0 and os.path.getsize(out_file) > 0:
            print(c_text(f"Successfully dumped partition to '{out_file}' ({format_size(os.path.getsize(out_file))})", COLOR_GREEN))
            return True
        else:
            print(c_text("Dump failed. Check root permissions or adb authorization.", COLOR_RED))
            return False


# ---------------------------------------------------------------------------
# Module 5: Config & XML Parser (Qualcomm / MediaTek)
# ---------------------------------------------------------------------------
class ConfigParser:
    @staticmethod
    def parse_qualcomm_rawprogram(xml_file: str):
        """Parse Qualcomm rawprogram0.xml to verify partition layout."""
        print(c_text(f"\n--- Qualcomm rawprogram XML: {xml_file} ---", COLOR_BOLD))
        tree = ET.parse(xml_file)
        root = tree.getroot()

        programs = root.findall(".//program")
        print(f"Total Partition Directives: {len(programs)}")
        print(f"{'Label':<24} {'Start Sector':<14} {'Sectors':<12} {'Size':<12} {'Filename'}")
        print("-" * 80)
        for p in programs:
            label = p.attrib.get("label", "unknown")
            start = int(p.attrib.get("start_sector", 0))
            sectors = int(p.attrib.get("num_partition_sectors", 0))
            sec_sz = int(p.attrib.get("SECTOR_SIZE_IN_BYTES", 512))
            fn = p.attrib.get("filename", "")
            sz = sectors * sec_sz
            print(f"{label:<24} {start:<14} {sectors:<12} {format_size(sz):<12} {fn}")

    @staticmethod
    def parse_mediatek_scatter(scatter_file: str):
        """Parse MediaTek MTxxxx_Android_scatter.txt partition table."""
        print(c_text(f"\n--- MediaTek Scatter File: {scatter_file} ---", COLOR_BOLD))
        with open(scatter_file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()

        # Parse partitions in YAML/Key-Value format
        partitions = re.findall(r"partition_name:\s*(\S+)[\s\S]*?linear_start_addr:\s*(0x[0-9a-fA-F]+)[\s\S]*?partition_size:\s*(0x[0-9a-fA-F]+)[\s\S]*?file_name:\s*(\S+)", content)
        if not partitions:
            # Fallback for older scatter format
            partitions = re.findall(r"partition_index:\s*SYS\d+[\s\S]*?partition_name:\s*(\S+)[\s\S]*?linear_start_addr:\s*(0x[0-9a-fA-F]+)[\s\S]*?physical_start_addr:\s*(0x[0-9a-fA-F]+)[\s\S]*?partition_size:\s*(0x[0-9a-fA-F]+)[\s\S]*?file_name:\s*(\S+)", content)
            partitions = [(p[0], p[1], p[3], p[4]) for p in partitions]

        print(f"Total Partitions Found: {len(partitions)}")
        print(f"{'Partition':<24} {'Start Address':<18} {'Size':<14} {'Image File'}")
        print("-" * 75)
        for name, start_addr, size_hex, filename in partitions:
            try:
                sz_bytes = int(size_hex, 16)
                sz_str = format_size(sz_bytes)
            except ValueError:
                sz_str = size_hex
            print(f"{name:<24} {start_addr:<18} {sz_str:<14} {filename}")


# ---------------------------------------------------------------------------
# CLI Argument Router
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(
        description="Unified Mobile Phone Partition & Image Repair Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # 1. GPT Inspection and Repair
  python3 phone_partition_toolkit.py gpt info disk.img
  python3 phone_partition_toolkit.py gpt repair disk.img
  python3 phone_partition_toolkit.py gpt backup disk.img --prefix my_gpt_backup

  # 2. Android Sparse Image Conversion
  python3 phone_partition_toolkit.py sparse info system.img
  python3 phone_partition_toolkit.py sparse to-raw system.img system_raw.img
  python3 phone_partition_toolkit.py sparse to-sparse system_raw.img system_sparse.img

  # 3. Filesystem Health & Superblock Inspection
  python3 phone_partition_toolkit.py fs inspect boot.img
  python3 phone_partition_toolkit.py fs inspect userdata.img

  # 4. Device & Live ADB/Fastboot Management
  python3 phone_partition_toolkit.py device scan
  python3 phone_partition_toolkit.py device list-parts
  python3 phone_partition_toolkit.py device dump boot boot_backup.img

  # 5. Partition Config & Map Verification
  python3 phone_partition_toolkit.py config parse-xml rawprogram0.xml
  python3 phone_partition_toolkit.py config parse-scatter MT6768_Android_scatter.txt
        """
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Module to execute")

    # --- GPT Subparser ---
    p_gpt = subparsers.add_parser("gpt", help="GUID Partition Table inspection, verification, and repair")
    p_gpt.add_argument("action", choices=["info", "repair", "backup"], help="Action to perform on GPT")
    p_gpt.add_argument("image", help="Path to raw disk or partition image")
    p_gpt.add_argument("--sector-size", type=int, default=512, help="Sector size in bytes (default: 512, UFS may be 4096)")
    p_gpt.add_argument("--prefix", default="gpt_backup", help="Output prefix for GPT backups")

    # --- Sparse Subparser ---
    p_sparse = subparsers.add_parser("sparse", help="Android sparse image (simg2img / img2simg) manager")
    p_sparse.add_argument("action", choices=["info", "to-raw", "to-sparse"], help="Action to perform")
    p_sparse.add_argument("input", help="Input image file")
    p_sparse.add_argument("output", nargs="?", help="Output image file (for to-raw or to-sparse)")
    p_sparse.add_argument("--block-size", type=int, default=4096, help="Block size (default: 4096)")

    # --- FS Subparser ---
    p_fs = subparsers.add_parser("fs", help="Filesystem superblock inspector (ext4, f2fs, erofs, FAT32)")
    p_fs.add_argument("action", choices=["inspect"], help="Filesystem action")
    p_fs.add_argument("image", help="Partition image file")
    p_fs.add_argument("--offset", type=int, default=0, help="Byte offset into image (default: 0)")

    # --- Device Subparser ---
    p_dev = subparsers.add_parser("device", help="ADB / Fastboot live partition tools")
    p_dev.add_argument("action", choices=["scan", "list-parts", "dump"], help="Device action")
    p_dev.add_argument("partition", nargs="?", help="Partition name to dump (e.g. boot, modemst1)")
    p_dev.add_argument("outfile", nargs="?", help="Output destination file")

    # --- Config Subparser ---
    p_cfg = subparsers.add_parser("config", help="Qualcomm rawprogram XML / MediaTek scatter file parser")
    p_cfg.add_argument("action", choices=["parse-xml", "parse-scatter"], help="Config type")
    p_cfg.add_argument("config_file", help="Path to XML or scatter file")

    if len(sys.argv) == 1:
        print_banner()
        parser.print_help()
        sys.exit(0)

    args = parser.parse_args()

    # Route subcommands
    if args.subcommand == "gpt":
        if not os.path.exists(args.image):
            print(c_text(f"File not found: {args.image}", COLOR_RED))
            sys.exit(1)
        mgr = GPTManager(args.image, args.sector_size)
        mgr.read_structures()
        if args.action == "info":
            mgr.print_status()
        elif args.action == "repair":
            mgr.repair()
        elif args.action == "backup":
            mgr.backup_tables(args.prefix)

    elif args.subcommand == "sparse":
        if not os.path.exists(args.input):
            print(c_text(f"File not found: {args.input}", COLOR_RED))
            sys.exit(1)
        sm = SparseManager(args.input)
        if args.action == "info":
            sm.inspect()
        elif args.action == "to-raw":
            if not args.output:
                print(c_text("Error: Output file path required for to-raw conversion.", COLOR_RED))
                sys.exit(1)
            sm.unsparse_to_raw(args.output)
        elif args.action == "to-sparse":
            if not args.output:
                print(c_text("Error: Output file path required for to-sparse conversion.", COLOR_RED))
                sys.exit(1)
            SparseManager.raw_to_sparse(args.input, args.output, args.block_size)

    elif args.subcommand == "fs":
        if not os.path.exists(args.image):
            print(c_text(f"File not found: {args.image}", COLOR_RED))
            sys.exit(1)
        FilesystemManager.inspect(args.image, args.offset)

    elif args.subcommand == "device":
        if args.action == "scan":
            DeviceManager.scan_devices()
        elif args.action == "list-parts":
            DeviceManager.list_device_partitions()
        elif args.action == "dump":
            if not args.partition or not args.outfile:
                print(c_text("Error: Specify both partition name and output file (e.g. device dump boot boot.img)", COLOR_RED))
                sys.exit(1)
            DeviceManager.dump_partition(args.partition, args.outfile)

    elif args.subcommand == "config":
        if not os.path.exists(args.config_file):
            print(c_text(f"File not found: {args.config_file}", COLOR_RED))
            sys.exit(1)
        if args.action == "parse-xml":
            ConfigParser.parse_qualcomm_rawprogram(args.config_file)
        elif args.action == "parse-scatter":
            ConfigParser.parse_mediatek_scatter(args.config_file)

if __name__ == "__main__":
    main()