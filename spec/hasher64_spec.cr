require "./spec_helper"

private def xxh_stream_sanity_buffer(len : Int32) : Bytes
  prime32 = 2654435761_u32
  buf = Bytes.new(len)
  byte_gen = prime32
  len.times do |i|
    buf[i] = (byte_gen >> 24).to_u8
    byte_gen = byte_gen &* byte_gen
  end
  buf
end

describe XXHash::Hasher64 do
  it "matches Cyan4973 official sanity vectors when streamed byte-by-byte and in chunks" do
    prime32 = 2654435761_u64
    buf = xxh_stream_sanity_buffer(222)

    vectors = [
      {0, 0_u64, 0xEF46DB3751D8E999_u64},
      {0, prime32, 0xAC75FDA2929B17EF_u64},
      {1, 0_u64, 0x4FCE394CC88952D8_u64},
      {1, prime32, 0x739840CB819FA723_u64},
      {14, 0_u64, 0xCFFA8DB881BC3A3D_u64},
      {14, prime32, 0x5B9611585EFCC9CB_u64},
      {222, 0_u64, 0x9DD507880DEBB03D_u64},
      {222, prime32, 0xDC515172B8EE0600_u64},
    ]

    vectors.each do |len, seed, expected|
      h_byte = XXHash.hasher64(seed)
      len.times { |i| h_byte.update(buf[i, 1]) }
      h_byte.final.should eq(expected)

      h_chunk = XXHash::Hasher64.new(seed)
      pos = 0
      step = 7
      while pos < len
        take = Math.min(step, len - pos)
        h_chunk.update(buf[pos, take])
        pos += take
      end
      h_chunk.final.should eq(expected)
    end
  end

  it "is bit-for-bit identical to one-shot hash64 for 1-byte chunks across all lengths 0..130" do
    data = Bytes.new(130) { |i| ((i * 37 + 11) & 0xFF).to_u8 }
    seeds = [0_u64, 2654435761_u64, 0xCAFEBABE_DEADBEEF_u64]

    seeds.each do |seed|
      (0..130).each do |len|
        slice = data[0, len]
        expected = XXHash.hash64(slice, seed)

        hasher = XXHash::Hasher64.new(seed)
        len.times { |i| hasher.update(slice[i, 1]) }
        hasher.total_len.should eq(len.to_u64)
        hasher.final.should eq(expected)
      end
    end
  end

  it "is bit-for-bit identical to one-shot hash64 across all fixed chunk sizes on short, medium, and large inputs" do
    lengths = [0, 1, 7, 15, 16, 31, 32, 33, 63, 64, 65, 222, 1024, 4099]
    chunk_sizes = [1, 2, 3, 4, 5, 7, 8, 13, 15, 16, 17, 31, 32, 33, 63, 64, 65, 100, 512]
    seeds = [0_u64, 0x9E3779B185EBCA87_u64]

    max_len = lengths.max
    data = Bytes.new(max_len) { |i| ((i * 29 + 3) & 0xFF).to_u8 }

    seeds.each do |seed|
      lengths.each do |len|
        slice = data[0, len]
        expected = XXHash.hash64(slice, seed)

        chunk_sizes.each do |chunk|
          hasher = XXHash::Hasher64.new(seed)
          pos = 0
          while pos < len
            take = Math.min(chunk, len - pos)
            hasher.update(slice[pos, take])
            pos += take
          end
          hasher.final.should eq(expected)
        end
      end
    end
  end

  it "is bit-for-bit identical to one-shot hash64 across random irregular chunk splits with empty chunks" do
    rng = Random.new(2026)
    data = Bytes.new(8192) { |i| ((i * 53 + 19) & 0xFF).to_u8 }

    50.times do
      len = rng.rand(0..data.size)
      seed = rng.next_u.to_u64 | (rng.next_u.to_u64 << 32)
      slice = data[0, len]
      expected = XXHash.hash64(slice, seed)

      hasher = XXHash::Hasher64.new(seed)
      pos = 0
      while pos < len
        # Occasionally inject empty slices to verify no-op safety
        hasher.update(Bytes.empty) if rng.rand(5) == 0
        max_take = Math.min(len - pos, rng.rand(4) == 0 ? 128 : 40)
        take = rng.rand(1..max_take)
        hasher.update(slice[pos, take])
        pos += take
      end
      hasher.update(Bytes.empty)

      hasher.total_len.should eq(len.to_u64)
      hasher.final.should eq(expected)
    end
  end

  it "supports mixing String and Bytes updates" do
    full = "The quick brown fox jumps over the lazy dog"
    hasher = XXHash::Hasher64.new
    hasher.update("The quick ")
    hasher.update("brown fox ".to_slice)
    hasher.update("")
    hasher.update("jumps over ")
    hasher.update("the lazy dog".to_slice)

    hasher.final.should eq(XXHash.hash64(full))
  end

  it "keeps #final non-destructive so mid-stream digests and repeated calls match one-shot prefixes" do
    data = Bytes.new(128) { |i| ((i * 17 + 9) & 0xFF).to_u8 }
    seed = 42_u64
    hasher = XXHash::Hasher64.new(seed)

    checkpoints = [0, 1, 5, 16, 31, 32, 33, 64, 95, 128]
    pos = 0
    checkpoints.each do |target|
      if target > pos
        hasher.update(data[pos, target - pos])
        pos = target
      end
      expected = XXHash.hash64(data[0, pos], seed)
      hasher.final.should eq(expected)
      # Calling #final a second time returns the exact same digest
      hasher.final.should eq(expected)
    end
  end

  it "resets cleanly with both default and custom seeds" do
    hasher = XXHash::Hasher64.new(123_u64)
    hasher.update("first payload spanning well over thirty-two bytes for stripe hashing")
    first_digest = hasher.final
    first_digest.should eq(XXHash.hash64("first payload spanning well over thirty-two bytes for stripe hashing", 123_u64))

    # Reset preserving seed
    hasher.reset
    hasher.seed.should eq(123_u64)
    hasher.total_len.should eq(0_u64)
    hasher.final.should eq(XXHash.hash64("", 123_u64))
    hasher.update("short")
    hasher.final.should eq(XXHash.hash64("short", 123_u64))

    # Reset with a new seed
    hasher.reset(999_u64)
    hasher.seed.should eq(999_u64)
    hasher.total_len.should eq(0_u64)
    hasher.update("another payload with new seed")
    hasher.final.should eq(XXHash.hash64("another payload with new seed", 999_u64))
  end
end
