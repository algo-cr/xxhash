module XXHash
  # Pure-Crystal implementation of Yann Collet's XXH64 (64-bit xxHash) non-cryptographic
  # hash algorithm. Produces outputs bit-identical to the reference C implementation.
  module XXHash64
    PRIME64_1 = 0x9E3779B185EBCA87_u64
    PRIME64_2 = 0xC2B2AE3D27D4EB4F_u64
    PRIME64_3 = 0x165667B19E3779F9_u64
    PRIME64_4 = 0x85EBCA77C2B2AE63_u64
    PRIME64_5 = 0x27D4EB2F165667C5_u64

    @[AlwaysInline]
    protected def self.rotl64(x : UInt64, r : Int32) : UInt64
      (x << r) | (x >> (64 - r))
    end

    @[AlwaysInline]
    protected def self.round(acc : UInt64, input : UInt64) : UInt64
      acc = acc &+ (input &* PRIME64_2)
      acc = rotl64(acc, 31)
      acc &* PRIME64_1
    end

    @[AlwaysInline]
    protected def self.merge_round(acc : UInt64, val : UInt64) : UInt64
      v = round(0_u64, val)
      acc ^= v
      (acc &* PRIME64_1) &+ PRIME64_4
    end

    @[AlwaysInline]
    protected def self.read_u64_le(ptr : Pointer(UInt8)) : UInt64
      ptr[0].to_u64 |
        (ptr[1].to_u64 << 8) |
        (ptr[2].to_u64 << 16) |
        (ptr[3].to_u64 << 24) |
        (ptr[4].to_u64 << 32) |
        (ptr[5].to_u64 << 40) |
        (ptr[6].to_u64 << 48) |
        (ptr[7].to_u64 << 56)
    end

    @[AlwaysInline]
    protected def self.read_u32_le(ptr : Pointer(UInt8)) : UInt32
      ptr[0].to_u32 |
        (ptr[1].to_u32 << 8) |
        (ptr[2].to_u32 << 16) |
        (ptr[3].to_u32 << 24)
    end

    @[AlwaysInline]
    protected def self.avalanche(h64 : UInt64) : UInt64
      h64 ^= h64 >> 33
      h64 = h64 &* PRIME64_2
      h64 ^= h64 >> 29
      h64 = h64 &* PRIME64_3
      h64 ^= h64 >> 32
      h64
    end

    @[AlwaysInline]
    protected def self.finalize(h64 : UInt64, cur : Pointer(UInt8), end_ptr : Pointer(UInt8)) : UInt64
      while cur + 8 <= end_ptr
        k1 = round(0_u64, read_u64_le(cur))
        h64 ^= k1
        h64 = (rotl64(h64, 27) &* PRIME64_1) &+ PRIME64_4
        cur += 8
      end

      if cur + 4 <= end_ptr
        h64 ^= read_u32_le(cur).to_u64 &* PRIME64_1
        h64 = (rotl64(h64, 23) &* PRIME64_2) &+ PRIME64_3
        cur += 4
      end

      while cur < end_ptr
        h64 ^= cur.value.to_u64 &* PRIME64_5
        h64 = rotl64(h64, 11) &* PRIME64_1
        cur += 1
      end

      avalanche(h64)
    end

    # Computes the 64-bit XXH64 hash of *bytes* with the given *seed*.
    def self.hash(bytes : Bytes, seed : UInt64 = 0_u64) : UInt64
      ptr = bytes.to_unsafe
      len = bytes.size
      cur = ptr
      end_ptr = ptr + len

      if len >= 32
        v1 = seed &+ PRIME64_1 &+ PRIME64_2
        v2 = seed &+ PRIME64_2
        v3 = seed
        v4 = seed &- PRIME64_1
        limit = end_ptr - 32

        while cur <= limit
          v1 = round(v1, read_u64_le(cur))
          v2 = round(v2, read_u64_le(cur + 8))
          v3 = round(v3, read_u64_le(cur + 16))
          v4 = round(v4, read_u64_le(cur + 24))
          cur += 32
        end

        h64 = rotl64(v1, 1) &+ rotl64(v2, 7) &+ rotl64(v3, 12) &+ rotl64(v4, 18)
        h64 = merge_round(h64, v1)
        h64 = merge_round(h64, v2)
        h64 = merge_round(h64, v3)
        h64 = merge_round(h64, v4)
      else
        h64 = seed &+ PRIME64_5
      end

      h64 = h64 &+ len.to_u64
      finalize(h64, cur, end_ptr)
    end

    # Computes the 64-bit XXH64 hash of *value*'s UTF-8 bytes.
    def self.hash(value : String, seed : UInt64 = 0_u64) : UInt64
      hash(value.to_slice, seed)
    end

    # Computes the 64-bit XXH64 hash of a single 64-bit unsigned integer (little-endian).
    @[AlwaysInline]
    def self.hash_u64(value : UInt64, seed : UInt64 = 0_u64) : UInt64
      h64 = (seed &+ PRIME64_5) &+ 8_u64
      k1 = round(0_u64, value)
      h64 ^= k1
      h64 = (rotl64(h64, 27) &* PRIME64_1) &+ PRIME64_4
      avalanche(h64)
    end
  end

  # Streaming 64-bit XXH64 hasher. Produces digests bit-for-bit identical to
  # `XXHash.hash64` regardless of how input bytes are chunked across `#update` calls.
  class Hasher64
    getter seed : UInt64
    getter total_len : UInt64

    @v1 : UInt64
    @v2 : UInt64
    @v3 : UInt64
    @v4 : UInt64
    @mem : StaticArray(UInt8, 32)
    @memsize : Int32
    @large_len : Bool

    def initialize(@seed : UInt64 = 0_u64)
      @total_len = 0_u64
      @v1 = @seed &+ XXHash64::PRIME64_1 &+ XXHash64::PRIME64_2
      @v2 = @seed &+ XXHash64::PRIME64_2
      @v3 = @seed
      @v4 = @seed &- XXHash64::PRIME64_1
      @mem = StaticArray(UInt8, 32).new(0_u8)
      @memsize = 0
      @large_len = false
    end

    # Resets the hasher state to start a fresh hash with *seed* (defaults to the
    # current seed).
    def reset(seed : UInt64 = @seed) : self
      @seed = seed
      @total_len = 0_u64
      @v1 = seed &+ XXHash64::PRIME64_1 &+ XXHash64::PRIME64_2
      @v2 = seed &+ XXHash64::PRIME64_2
      @v3 = seed
      @v4 = seed &- XXHash64::PRIME64_1
      @memsize = 0
      @large_len = false
      self
    end

    # Feeds *bytes* into the streaming hasher.
    def update(bytes : Bytes) : self
      len = bytes.size
      return self if len == 0

      cur = bytes.to_unsafe
      end_ptr = cur + len
      @total_len &+= len.to_u64
      @large_len = true if len >= 32 || @total_len >= 32_u64

      if @memsize + len < 32
        (@mem.to_unsafe + @memsize).copy_from(cur, len)
        @memsize += len
        return self
      end

      if @memsize > 0
        fill = 32 - @memsize
        (@mem.to_unsafe + @memsize).copy_from(cur, fill)
        mem_ptr = @mem.to_unsafe
        @v1 = XXHash64.round(@v1, XXHash64.read_u64_le(mem_ptr))
        @v2 = XXHash64.round(@v2, XXHash64.read_u64_le(mem_ptr + 8))
        @v3 = XXHash64.round(@v3, XXHash64.read_u64_le(mem_ptr + 16))
        @v4 = XXHash64.round(@v4, XXHash64.read_u64_le(mem_ptr + 24))
        cur += fill
        @memsize = 0
      end

      if cur + 32 <= end_ptr
        limit = end_ptr - 32
        v1 = @v1
        v2 = @v2
        v3 = @v3
        v4 = @v4
        while cur <= limit
          v1 = XXHash64.round(v1, XXHash64.read_u64_le(cur))
          v2 = XXHash64.round(v2, XXHash64.read_u64_le(cur + 8))
          v3 = XXHash64.round(v3, XXHash64.read_u64_le(cur + 16))
          v4 = XXHash64.round(v4, XXHash64.read_u64_le(cur + 24))
          cur += 32
        end
        @v1 = v1
        @v2 = v2
        @v3 = v3
        @v4 = v4
      end

      if cur < end_ptr
        rem = (end_ptr - cur).to_i32
        @mem.to_unsafe.copy_from(cur, rem)
        @memsize = rem
      end

      self
    end

    # Feeds *value*'s UTF-8 bytes into the streaming hasher.
    def update(value : String) : self
      update(value.to_slice)
    end

    # Computes and returns the current 64-bit XXH64 digest without mutating the
    # internal streaming state, allowing additional `#update` calls afterwards.
    def final : UInt64
      if @large_len
        h64 = XXHash64.rotl64(@v1, 1) &+
              XXHash64.rotl64(@v2, 7) &+
              XXHash64.rotl64(@v3, 12) &+
              XXHash64.rotl64(@v4, 18)
        h64 = XXHash64.merge_round(h64, @v1)
        h64 = XXHash64.merge_round(h64, @v2)
        h64 = XXHash64.merge_round(h64, @v3)
        h64 = XXHash64.merge_round(h64, @v4)
      else
        h64 = @seed &+ XXHash64::PRIME64_5
      end

      h64 = h64 &+ @total_len
      mem_ptr = @mem.to_unsafe
      XXHash64.finalize(h64, mem_ptr, mem_ptr + @memsize)
    end
  end
end
