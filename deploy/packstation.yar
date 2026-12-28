// Rules for ClamAV, next to packstation.ldb, for ZIP files that it calls clean without a look at their content. It reads
// the header in front of each entry and trusts its size. Other programs read the directory at the end. These rules
// compare the two, and match when they differ. ClamAV also skips entries without a size in that header ("streamed") when
// other data comes before the ZIP file.
//
// Only the last end record counts. An archive with a ZIP file inside does not match: ClamAV unpacks it and checks it again.
// For ClamAV, 0xFFFFF is 0 and 0xFFFFFFFF is not 4294967295, so large numbers are decimal. It cannot read the last two
// bytes of a file. A million entries would take too long, and match without a look at them.

// e: the end record. start: where the ZIP file starts. h: the header of an entry.
rule Packstation_NotScanned_Zip_Header
{
  strings:
    $entry = { 50 4B 01 02 }
    $end = { 50 4B 05 06 }
  condition:
    $end and for any e in (@end[#end]) : (
      not uint32(e - 20) == 0x07064B50 and
      // The file starts or ends as a ZIP file, or the record has a directory. Otherwise, these are only four bytes.
      ( uint32(0) == 0x04034B50 or e + 22 == filesize or e + 22 + uint16(e + 20) == filesize or
        uint32(e - uint32(e + 12)) == 0x02014B50 ) and
      // An empty ZIP file
      not ( uint32(0) != 0x04034B50 and uint32(e + 12) == 0 and uint16(e + 10) == 0 ) and
      not (
        uint32(e - uint32(e + 12)) == 0x02014B50 and #entry < 1000000 and
        for any start in (e - uint32(e + 12) - uint32(e + 16)) : (
          for all i in (1..#entry % 1000000) : (
            @entry[i] < e - uint32(e + 12) or @entry[i] > e or
            for any h in (start + uint32(@entry[i] + 42)) : (
              uint32(h) == 0x04034B50 and
              uint16(h + 8) == uint16(@entry[i] + 10) and
              uint32(h + 18) != 4294967295 and
              ( uint32(h + 18) == uint32(@entry[i] + 20) or
                ( uint32(h + 18) == 0 and uint16(h + 6) & 8 != 0 and
                  ( ( start == 0 and uint32(0) == 0x04034B50 ) or not ( e + 22 == filesize or e + 22 + uint16(e + 20) == filesize ) ) ) )
            )
          )
        )
      )
    )
}

// The same for ZIP64. z: the ZIP64 end record, in front of its locator and the end record.
rule Packstation_NotScanned_Zip64_Header
{
  strings:
    $entry = { 50 4B 01 02 }
    $end = { 50 4B 05 06 }
  condition:
    $end and for any z in (@end[#end] - 76) : (
      uint32(z + 56) == 0x07064B50 and
      not (
        uint32(z) == 0x06064B50 and uint32(z + 44) == 0 and uint32(z + 52) == 0 and
        // The end record says the same, or that the numbers are in the ZIP64 record.
        ( uint32(z + 88) == uint32(z + 40) or uint32(z + 88) == 4294967295 ) and
        ( uint32(z + 92) == uint32(z + 48) or uint32(z + 92) == 4294967295 ) and
        uint32(z - uint32(z + 40)) == 0x02014B50 and #entry < 1000000 and
        for any start in (z - uint32(z + 40) - uint32(z + 48)) : (
          for all i in (1..#entry % 1000000) : (
            @entry[i] < z - uint32(z + 40) or @entry[i] > z or
            for any h in (start + uint32(@entry[i] + 42)) : (
              uint32(h) == 0x04034B50 and
              uint16(h + 8) == uint16(@entry[i] + 10) and
              uint32(h + 18) != 4294967295 and
              ( uint32(h + 18) == uint32(@entry[i] + 20) or
                ( uint32(h + 18) == 0 and uint16(h + 6) & 8 != 0 and
                  ( ( start == 0 and uint32(0) == 0x04034B50 ) or not ( z + 98 == filesize or z + 98 + uint16(z + 96) == filesize ) ) ) )
            )
          )
        )
      )
    )
}

// An end record in the comment of another: programs do not agree which one counts.
rule Packstation_NotScanned_Zip_Two_Ends
{
  strings:
    $end = { 50 4B 05 06 }
  condition:
    for any i in (2..#end) : (
      @end[i] >= @end[i - 1] + 22 and @end[i] < @end[i - 1] + 22 + uint16(@end[i - 1] + 20) and
      // It is a real one, and not only these four bytes in a program.
      ( uint32(@end[i - 1] - uint32(@end[i - 1] + 12)) == 0x02014B50 or uint32(@end[i - 1] - 20) == 0x07064B50 or
        @end[i - 1] + 22 + uint16(@end[i - 1] + 20) == filesize )
    )
}
