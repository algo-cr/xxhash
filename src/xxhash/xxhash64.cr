module XXHash
  # Pure-Crystal implementation of Yann Collet's XXH64 (64-bit xxHash) non-cryptographic
  # hash algorithm. Produces outputs bit-identical to the reference C implementation.
  #
  # ```
  # XXHash::XXHash64.hash("hello world")
  # XXHash::XXHash64.hash_u64(42_u64, seed: 123_u64)
  # ```
  module XXHash64
    # First 64-bit XXH64 mixing prime constant.
    PRIME64_1 = 0x9E3779B185EBCA87_u64

    # Second 64-bit XXH64 mixing prime constant.
    PRIME64_2 = 0xC2B2AE3D27D4EB4F_u64

    # Third 64-bit XXH64 mixing prime constant.
    PRIME64_3 = 0x165667B19E3779F9_u64

    # Fourth 64-bit XXH64 mixing prime constant.
    PRIME64_4 = 0x85EBCA77C2B2AE63_u64

    # Fifth 64-bit XXH64 mixing prime constant.
    PRIME64_5 = 0x27D4EB2F165667C5_u64

    # :nodoc:
    @[AlwaysInline]
    protected def self.rotl64(x : UInt64, r : Int32) : UInt64
      (x << r) | (x >> (64 - r))
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.round(acc : UInt64, input : UInt64) : UInt64
      acc = acc &+ (input &* PRIME64_2)
      acc = rotl64(acc, 31)
      acc &* PRIME64_1
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.merge_round(acc : UInt64, val : UInt64) : UInt64
      v = round(0_u64, val)
      acc ^= v
      (acc &* PRIME64_1) &+ PRIME64_4
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.read_u64_le(ptr : Pointer(UInt8)) : UInt64
      {% if flag?(:big_endian) %}
        ptr[0].to_u64 |
          (ptr[1].to_u64 << 8) |
          (ptr[2].to_u64 << 16) |
          (ptr[3].to_u64 << 24) |
          (ptr[4].to_u64 << 32) |
          (ptr[5].to_u64 << 40) |
          (ptr[6].to_u64 << 48) |
          (ptr[7].to_u64 << 56)
      {% else %}
        val = uninitialized UInt64
        Intrinsics.memcpy(pointerof(val).as(Void*), ptr.as(Void*), 8_u64, false)
        val
      {% end %}
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.read_u32_le(ptr : Pointer(UInt8)) : UInt32
      {% if flag?(:big_endian) %}
        ptr[0].to_u32 |
          (ptr[1].to_u32 << 8) |
          (ptr[2].to_u32 << 16) |
          (ptr[3].to_u32 << 24)
      {% else %}
        val = uninitialized UInt32
        Intrinsics.memcpy(pointerof(val).as(Void*), ptr.as(Void*), 4_u64, false)
        val
      {% end %}
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.copy_small(dst : Pointer(UInt8), src : Pointer(UInt8), len : Int32) : Nil
      if len >= 16
        Intrinsics.memcpy(dst.as(Void*), src.as(Void*), 16_u64, false)
        Intrinsics.memcpy((dst + (len - 16)).as(Void*), (src + (len - 16)).as(Void*), 16_u64, false)
      elsif len >= 8
        Intrinsics.memcpy(dst.as(Void*), src.as(Void*), 8_u64, false)
        Intrinsics.memcpy((dst + (len - 8)).as(Void*), (src + (len - 8)).as(Void*), 8_u64, false)
      elsif len >= 4
        Intrinsics.memcpy(dst.as(Void*), src.as(Void*), 4_u64, false)
        Intrinsics.memcpy((dst + (len - 4)).as(Void*), (src + (len - 4)).as(Void*), 4_u64, false)
      elsif len >= 2
        Intrinsics.memcpy(dst.as(Void*), src.as(Void*), 2_u64, false)
        Intrinsics.memcpy((dst + (len - 2)).as(Void*), (src + (len - 2)).as(Void*), 2_u64, false)
      elsif len == 1
        dst.value = src.value
      end
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.avalanche(h64 : UInt64) : UInt64
      h64 ^= h64 >> 33
      h64 = h64 &* PRIME64_2
      h64 ^= h64 >> 29
      h64 = h64 &* PRIME64_3
      h64 ^= h64 >> 32
      h64
    end

    # :nodoc:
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
    @[AlwaysInline]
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
  #
  # ```
  # hasher = XXHash::Hasher64.new(seed: 0_u64)
  # hasher.update("hello ")
  # hasher.update("world")
  # hasher.final == XXHash.hash64("hello world") # => true
  #
  # hasher.reset(seed: 99_u64)
  # hasher.update("another message").final
  # ```
  class Hasher64
    # Initial 64-bit seed configured for the current stream.
    getter seed : UInt64

    # Total number of input bytes fed via `#update` since initialization or `#reset`.
    getter total_len : UInt64

    @v1 : UInt64
    @v2 : UInt64
    @v3 : UInt64
    @v4 : UInt64
    @mem : StaticArray(UInt8, 32)
    @memsize : Int32
    @large_len : Bool

    # Creates a new streaming 64-bit XXH64 hasher initialized with *seed*.
    def initialize(@seed : UInt64 = 0_u64)
      @total_len = 0_u64
      @v1 = 0_u64
      @v2 = 0_u64
      @v3 = 0_u64
      @v4 = 0_u64
      @mem = uninitialized StaticArray(UInt8, 32)
      @memsize = 0
      @large_len = false
    end

    # Resets the hasher state to start a fresh hash with *seed* (defaults to the
    # current seed).
    @[AlwaysInline]
    def reset(seed : UInt64 = @seed) : self
      @seed = seed
      @total_len = 0_u64
      @memsize = 0
      @large_len = false
      self
    end

    # Feeds *bytes* into the streaming hasher.
    def update(bytes : Bytes) : self
      len = bytes.size
      return self if len == 0

      cur = bytes.to_unsafe
      @total_len &+= len.to_u64!

      memsize = @memsize
      if memsize + len < 32
        XXHash64.copy_small(@mem.to_unsafe + memsize, cur, len)
        @memsize = memsize + len
        return self
      end

      unless @large_len
        s = @seed
        @v1 = s &+ XXHash64::PRIME64_1 &+ XXHash64::PRIME64_2
        @v2 = s &+ XXHash64::PRIME64_2
        @v3 = s
        @v4 = s &- XXHash64::PRIME64_1
        @large_len = true
      end

      end_ptr = cur + len

      if memsize > 0
        fill = 32 - memsize
        mem_ptr = @mem.to_unsafe
        XXHash64.copy_small(mem_ptr + memsize, cur, fill)
        @v1 = XXHash64.round(@v1, XXHash64.read_u64_le(mem_ptr))
        @v2 = XXHash64.round(@v2, XXHash64.read_u64_le(mem_ptr + 8))
        @v3 = XXHash64.round(@v3, XXHash64.read_u64_le(mem_ptr + 16))
        @v4 = XXHash64.round(@v4, XXHash64.read_u64_le(mem_ptr + 24))
        cur += fill
        @memsize = 0
      end

      if cur + 32 <= end_ptr
        v1 = @v1
        v2 = @v2
        v3 = @v3
        v4 = @v4
        limit = end_ptr - 32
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
        rem = (end_ptr - cur).to_i32!
        XXHash64.copy_small(@mem.to_unsafe, cur, rem)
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
