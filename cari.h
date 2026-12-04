// SPDX-License-Identifier: CC0-1.0
// Public-domain example code (CC0) - see LICENSE.
#ifndef BSCHUB_EXAMPLE_CARI_H
#define BSCHUB_EXAMPLE_CARI_H

// cari.h
// =============================================================================
// CARI files: Certificate Authority Requirements Interchange, ANSI/ASHRAE
// 135-2024 Annex AA.2 (Addendum cs to 135-2020). A CARI file is a zip of a
// strict folder tree with the root folder cert1/:
//
//   cert1/vendor-data, request-notes.txt          optional (request)
//   cert1/response-notes.txt, errors.txt          optional / on errors (response)
//   cert1/device-<instance>/                      one per device
//       router/                                   empty: it routes between SC networks
//       port-<id>/                                one per BACnet/SC port
//           hub/                                  empty: this port is a hub function
//           csr-<name>.pem                        the request (PKCS#10)
//           key-<name>.pem                        optional; the CA ignores it but keeps it
//           opr-<name>.pem                        the signed operational certificate (response)
//   cert1/issuer/iss-1.pem, iss-2.pem             the issuer(s) (response)
//
// This file holds the zip reader/writer (on zlib) and the tree model. The
// hub's request and the checks on a CA's response are in cert_tool.cpp. The
// zip reader is written for input from anyone: it checks sizes, entry counts,
// compression methods and every path before anything is extracted, and
// refuses anything else.
// =============================================================================

#include <stdint.h>

#include <map>
#include <set>
#include <string>
#include <vector>

namespace Cari {

// Limits on a zip the hub reads (this hub's own, generous for a site's worth
// of devices).
static const size_t MAX_ZIP_BYTES = 4 * 1024 * 1024;
static const size_t MAX_ENTRIES = 4096;
static const size_t MAX_TOTAL_UNCOMPRESSED = 16 * 1024 * 1024;

// A CARI tree in memory: file path -> contents, and the (possibly empty)
// folders. Paths are relative, '/'-separated, start with "cert1", and have no
// trailing '/'.
struct Tree {
    std::map<std::string, std::string> files;
    std::set<std::string> folders;

    void AddFile(const std::string& path, const std::string& bytes);  // adds the parent folders too
    void AddFolder(const std::string& path);                          // and its parents
    void Remove(const std::string& path);
    bool Has(const std::string& path) const { return files.count(path) != 0; }
};

// --- zip ---------------------------------------------------------------------

// Reads a zip (stored or deflate entries only; no encryption, no zip64).
// Folder entries ("name/") go to `folders`. False with a reason on anything
// malformed or over the limits above.
bool ReadZip(const std::string& zipBytes, Tree* out, std::string* error);

// Writes `tree` as a zip (deflate), folders as their own entries so empty
// ones (hub/, router/) survive.
std::string WriteZip(const Tree& tree);

}  // namespace Cari

#endif  // BSCHUB_EXAMPLE_CARI_H
