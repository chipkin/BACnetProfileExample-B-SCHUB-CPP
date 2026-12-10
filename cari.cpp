// SPDX-License-Identifier: CC0-1.0
// Public-domain example code (CC0) - see LICENSE.
//
// cari.cpp - see cari.h.

#include "cari.h"

#include <zlib.h>

#include <stdio.h>
#include <time.h>

#include <cstring>
#include <sstream>

namespace Cari {
namespace {

// --- little-endian helpers ---------------------------------------------------

uint16_t Get16(const std::string& b, size_t at) {
    return (uint16_t)((uint8_t)b[at] | ((uint8_t)b[at + 1] << 8));
}
uint32_t Get32(const std::string& b, size_t at) {
    return (uint32_t)Get16(b, at) | ((uint32_t)Get16(b, at + 2) << 16);
}
void Put16(std::string* b, uint16_t v) {
    b->push_back((char)(v & 0xFF));
    b->push_back((char)(v >> 8));
}
void Put32(std::string* b, uint32_t v) {
    Put16(b, (uint16_t)(v & 0xFFFF));
    Put16(b, (uint16_t)(v >> 16));
}

const uint32_t LOCAL_HEADER_SIG = 0x04034b50;
const uint32_t CENTRAL_HEADER_SIG = 0x02014b50;
const uint32_t END_OF_CENTRAL_DIR_SIG = 0x06054b50;

bool Inflate(const std::string& in, size_t expected, std::string* out) {
    out->assign(expected, '\0');
    z_stream s;
    std::memset(&s, 0, sizeof(s));
    if (inflateInit2(&s, -MAX_WBITS) != Z_OK) {  // raw deflate, as zip stores it
        return false;
    }
    s.next_in = (Bytef*)in.data();
    s.avail_in = (uInt)in.size();
    s.next_out = (Bytef*)&(*out)[0];
    s.avail_out = (uInt)expected;
    const int rc = inflate(&s, Z_FINISH);
    const bool ok = rc == Z_STREAM_END && s.total_out == expected;
    inflateEnd(&s);
    return ok || (expected == 0 && rc == Z_BUF_ERROR);
}

std::string Deflate(const std::string& in) {
    z_stream s;
    std::memset(&s, 0, sizeof(s));
    deflateInit2(&s, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -MAX_WBITS, 8, Z_DEFAULT_STRATEGY);
    std::string out(deflateBound(&s, (uLong)in.size()), '\0');
    s.next_in = (Bytef*)in.data();
    s.avail_in = (uInt)in.size();
    s.next_out = (Bytef*)&out[0];
    s.avail_out = (uInt)out.size();
    deflate(&s, Z_FINISH);
    out.resize(s.total_out);
    deflateEnd(&s);
    return out;
}

// A path a zip may name: relative, '/'-separated, no "." or ".." parts, no
// backslash, colon or control characters.
bool IsSafeZipPath(const std::string& path) {
    if (path.empty() || path[0] == '/' || path.find('\\') != std::string::npos ||
        path.find(':') != std::string::npos) {
        return false;
    }
    std::stringstream parts(path);
    std::string part;
    while (std::getline(parts, part, '/')) {
        if (part.empty() || part == "." || part == "..") {
            return false;
        }
        for (const char c : part) {
            if ((unsigned char)c < 0x20 || c == 0x7F) {
                return false;
            }
        }
    }
    return true;
}

std::vector<std::string> Split(const std::string& path) {
    std::vector<std::string> parts;
    std::stringstream in(path);
    std::string part;
    while (std::getline(in, part, '/')) {
        parts.push_back(part);
    }
    return parts;
}

}  // namespace

// --- Tree ----------------------------------------------------------------------

void Tree::AddFolder(const std::string& path) {
    std::string partial;
    for (const std::string& part : Split(path)) {
        partial += (partial.empty() ? "" : "/") + part;
        folders.insert(partial);
    }
}

void Tree::AddFile(const std::string& path, const std::string& bytes) {
    const size_t slash = path.rfind('/');
    if (slash != std::string::npos) {
        AddFolder(path.substr(0, slash));
    }
    files[path] = bytes;
}

void Tree::Remove(const std::string& path) {
    files.erase(path);
}

// --- zip -------------------------------------------------------------------------

bool ReadZip(const std::string& zip, Tree* out, std::string* error) {
    *out = Tree();
    if (zip.size() > MAX_ZIP_BYTES) {
        *error = "the file is " + std::to_string(zip.size()) + " bytes; the limit is " +
                 std::to_string(MAX_ZIP_BYTES);
        return false;
    }
    if (zip.size() < 22 || Get32(zip, 0) != LOCAL_HEADER_SIG) {
        *error = "not a zip file (a CARI file is a .zip with a cert1/ folder in it)";
        return false;
    }
    // The end-of-central-directory record: within the last 64 KiB + 22 bytes.
    size_t eocd = std::string::npos;
    const size_t lowest = zip.size() > 65557 ? zip.size() - 65557 : 0;
    for (size_t at = zip.size() - 22 + 1; at-- > lowest;) {
        if (Get32(zip, at) == END_OF_CENTRAL_DIR_SIG) {
            eocd = at;
            break;
        }
    }
    if (eocd == std::string::npos) {
        *error = "the zip file is damaged (no end-of-central-directory record)";
        return false;
    }
    const uint16_t entries = Get16(zip, eocd + 10);
    const uint32_t cdSize = Get32(zip, eocd + 12);
    const uint32_t cdOffset = Get32(zip, eocd + 16);
    if (Get16(zip, eocd + 4) != 0 || Get16(zip, eocd + 6) != 0 || entries != Get16(zip, eocd + 8)) {
        *error = "multi-part zip files are not supported";
        return false;
    }
    if (entries > MAX_ENTRIES) {
        *error = "the zip has " + std::to_string(entries) + " entries; the limit is " + std::to_string(MAX_ENTRIES);
        return false;
    }
    if ((uint64_t)cdOffset + cdSize > eocd) {
        *error = "the zip file is damaged (central directory out of range)";
        return false;
    }
    size_t total = 0;
    size_t at = cdOffset;
    for (uint16_t i = 0; i < entries; ++i) {
        if (at + 46 > eocd || Get32(zip, at) != CENTRAL_HEADER_SIG) {
            *error = "the zip file is damaged (central directory entry " + std::to_string(i) + ")";
            return false;
        }
        const uint16_t flags = Get16(zip, at + 8);
        const uint16_t method = Get16(zip, at + 10);
        const uint32_t crc = Get32(zip, at + 16);
        const uint32_t csize = Get32(zip, at + 20);
        const uint32_t usize = Get32(zip, at + 24);
        const uint16_t nameLen = Get16(zip, at + 28);
        const uint16_t extraLen = Get16(zip, at + 30);
        const uint16_t commentLen = Get16(zip, at + 32);
        const uint32_t localOffset = Get32(zip, at + 42);
        if (at + 46 + nameLen > eocd) {
            *error = "the zip file is damaged (entry name out of range)";
            return false;
        }
        std::string name = zip.substr(at + 46, nameLen);
        at += 46 + nameLen + extraLen + commentLen;

        if ((flags & 0x0001) != 0) {
            *error = "\"" + name + "\" is encrypted; CARI files are not";
            return false;
        }
        if (csize == 0xFFFFFFFF || usize == 0xFFFFFFFF || localOffset == 0xFFFFFFFF) {
            *error = "zip64 files are not supported";
            return false;
        }
        if (method != 0 && method != 8) {
            *error = "\"" + name + "\" uses compression method " + std::to_string(method) +
                     "; only stored (0) and deflate (8) are supported";
            return false;
        }
        const bool isFolder = !name.empty() && name.back() == '/';
        if (isFolder) {
            name.pop_back();
        }
        if (!IsSafeZipPath(name)) {
            *error = "unsafe path in the zip: \"" + name + "\"";
            return false;
        }
        if (isFolder) {
            out->AddFolder(name);
            continue;
        }
        total += usize;
        if (total > MAX_TOTAL_UNCOMPRESSED) {
            *error = "the zip unpacks to more than " + std::to_string(MAX_TOTAL_UNCOMPRESSED) + " bytes";
            return false;
        }
        if ((uint64_t)localOffset + 30 > zip.size() || Get32(zip, localOffset) != LOCAL_HEADER_SIG) {
            *error = "the zip file is damaged (local header for \"" + name + "\")";
            return false;
        }
        const size_t dataAt = localOffset + 30 + Get16(zip, localOffset + 26) + Get16(zip, localOffset + 28);
        if ((uint64_t)dataAt + csize > zip.size()) {
            *error = "the zip file is damaged (data for \"" + name + "\" out of range)";
            return false;
        }
        const std::string compressed = zip.substr(dataAt, csize);
        std::string data;
        if (method == 0) {
            if (csize != usize) {
                *error = "the zip file is damaged (size of \"" + name + "\")";
                return false;
            }
            data = compressed;
        } else if (!Inflate(compressed, usize, &data)) {
            *error = "could not decompress \"" + name + "\"";
            return false;
        }
        if (crc32(0L, (const Bytef*)data.data(), (uInt)data.size()) != crc) {
            *error = "\"" + name + "\" is damaged (CRC mismatch)";
            return false;
        }
        if (out->files.count(name) != 0) {
            *error = "\"" + name + "\" appears twice in the zip";
            return false;
        }
        out->AddFile(name, data);
    }
    return true;
}

std::string WriteZip(const Tree& tree) {
    // Every folder (with a trailing '/') then every file, in path order, so the
    // zip lists cert1/ first.
    struct Entry {
        std::string name;
        std::string data;
    };
    std::vector<Entry> entries;
    for (const std::string& folder : tree.folders) {
        entries.push_back({folder + "/", std::string()});
    }
    for (const auto& file : tree.files) {
        entries.push_back({file.first, file.second});
    }

    // DOS date/time of "now", for every entry.
    const time_t now = time(nullptr);
    struct tm t;
#if defined(_WIN32)
    localtime_s(&t, &now);
#else
    localtime_r(&now, &t);
#endif
    const uint16_t dosTime = (uint16_t)((t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec / 2));
    const uint16_t dosDate = (uint16_t)(((t.tm_year - 80) << 9) | ((t.tm_mon + 1) << 5) | t.tm_mday);

    std::string zip;
    std::string central;
    for (const Entry& e : entries) {
        const bool isFolder = e.name.back() == '/';
        const std::string body = isFolder ? std::string() : Deflate(e.data);
        const uint16_t method = isFolder ? 0 : 8;
        const uint32_t crc = (uint32_t)crc32(0L, (const Bytef*)e.data.data(), (uInt)e.data.size());
        const uint32_t offset = (uint32_t)zip.size();

        Put32(&zip, LOCAL_HEADER_SIG);
        Put16(&zip, 20);       // version needed
        Put16(&zip, 0x0800);   // UTF-8 names
        Put16(&zip, method);
        Put16(&zip, dosTime);
        Put16(&zip, dosDate);
        Put32(&zip, crc);
        Put32(&zip, (uint32_t)body.size());
        Put32(&zip, (uint32_t)e.data.size());
        Put16(&zip, (uint16_t)e.name.size());
        Put16(&zip, 0);
        zip += e.name;
        zip += body;

        Put32(&central, CENTRAL_HEADER_SIG);
        Put16(&central, 20);   // version made by
        Put16(&central, 20);
        Put16(&central, 0x0800);
        Put16(&central, method);
        Put16(&central, dosTime);
        Put16(&central, dosDate);
        Put32(&central, crc);
        Put32(&central, (uint32_t)body.size());
        Put32(&central, (uint32_t)e.data.size());
        Put16(&central, (uint16_t)e.name.size());
        Put16(&central, 0);    // extra
        Put16(&central, 0);    // comment
        Put16(&central, 0);    // disk
        Put16(&central, 0);    // internal attributes
        Put32(&central, isFolder ? 0x10 : 0);  // external: MS-DOS directory bit
        Put32(&central, offset);
        central += e.name;
    }
    const uint32_t cdOffset = (uint32_t)zip.size();
    zip += central;
    Put32(&zip, END_OF_CENTRAL_DIR_SIG);
    Put16(&zip, 0);
    Put16(&zip, 0);
    Put16(&zip, (uint16_t)entries.size());
    Put16(&zip, (uint16_t)entries.size());
    Put32(&zip, (uint32_t)central.size());
    Put32(&zip, cdOffset);
    Put16(&zip, 0);
    return zip;
}

}  // namespace Cari
