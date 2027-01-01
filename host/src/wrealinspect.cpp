// wrealinspect: portable inspection tool for Windows ARM64 PE32+ images.
//
// It uses only windroid_core (PeImage, PeExecutable and service_stub_scan) so
// that real Windows files can be checked against the same parsing code the
// Android runtime uses. The tool reads a file supplied by the caller; WinDroid
// does not ship or download any Microsoft image itself.
//
// Usage: wrealinspect <pe-file> [--list]

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "windroid/pe_image.hpp"
#include "windroid/pe_loader.hpp"
#include "windroid/service_stub_scan.hpp"

namespace {

std::string hex(std::uint64_t value, unsigned width = 0) {
    char buffer[32];
    std::snprintf(buffer, sizeof(buffer), "%0*llx", static_cast<int>(width),
                  static_cast<unsigned long long>(value));
    return buffer;
}

bool inspect(const std::string& path, bool list_stubs) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        std::fprintf(stderr, "wrealinspect: cannot open '%s'\n", path.c_str());
        return false;
    }
    const std::vector<char> raw((std::istreambuf_iterator<char>(file)),
                                std::istreambuf_iterator<char>());
    if (raw.empty()) {
        std::fprintf(stderr, "wrealinspect: '%s' is empty or unreadable\n", path.c_str());
        return false;
    }
    std::vector<std::byte> bytes(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i) {
        bytes[i] = static_cast<std::byte>(static_cast<unsigned char>(raw[i]));
    }

    std::printf("file=%s\n", path.c_str());
    std::printf("size=%zu\n", bytes.size());

    windroid::PeError pe_error = windroid::PeError::None;
    const auto image = windroid::PeImage::parse(bytes, &pe_error);
    if (!image) {
        std::printf("pe_image=error error=%s\n", std::string(windroid::to_string(pe_error)).c_str());
        return false;
    }
    const auto scan = windroid::scan_service_stubs(*image);
    std::printf("pe_image=ok machine=0x%x image_base=0x%llx sections=%zu named_exports=%zu\n",
                static_cast<unsigned>(image->machine()),
                static_cast<unsigned long long>(image->image_base()),
                image->section_count(), scan.named_exports);
    std::printf("service_stubs=%zu unique_ssn=%zu aligned_16=%zu returning=%zu zero_padded=%zu\n",
                scan.svc_stubs, scan.unique_ssn, scan.aligned_slots, scan.returning_stubs,
                scan.zero_padded_stubs);
    std::printf("forwarders=%zu non_stubs=%zu max_slot_size=%zu\n", scan.forwarders,
                scan.non_stubs, windroid::kServiceStubSlotSize);
    if (scan.min_ssn && scan.max_ssn) {
        std::printf("ssn_range=0x%x..0x%x\n", static_cast<unsigned>(*scan.min_ssn),
                    static_cast<unsigned>(*scan.max_ssn));
    } else {
        std::printf("ssn_range=none\n");
    }

    windroid::PeLoadError load_error = windroid::PeLoadError::None;
    const auto executable = windroid::PeExecutable::parse(bytes, &load_error);
    if (!executable) {
        std::printf("loader=error error=%s\n", std::string(windroid::to_string(load_error)).c_str());
    } else {
        std::printf("loader=ok sections=%zu imports=%zu dll=%d size_of_image=0x%x entry_rva=0x%x "
                    "has_relocations=%d dynamic_base=%d\n",
                    executable->sections().size(), executable->imports().size(),
                    executable->is_dll() ? 1 : 0, executable->size_of_image(),
                    executable->entry_point_rva(), executable->has_relocations() ? 1 : 0,
                    executable->dynamic_base() ? 1 : 0);
        std::vector<std::byte> laid_out;
        windroid::PeLoadError layout_error = windroid::PeLoadError::None;
        if (executable->layout(laid_out, &layout_error)) {
            std::printf("layout=ok bytes=%zu\n", laid_out.size());
        } else {
            std::printf("layout=error error=%s\n", std::string(windroid::to_string(layout_error)).c_str());
        }
    }

    if (list_stubs) {
        for (const auto& stub : scan.stubs) {
            std::printf("stub %s ordinal=%u rva=0x%x ssn=0x%x aligned=%d ret=%d pad=%d\n",
                        stub.name.c_str(), stub.ordinal, stub.rva, static_cast<unsigned>(stub.ssn),
                        stub.aligned_16 ? 1 : 0, stub.returns ? 1 : 0, stub.zero_padding ? 1 : 0);
        }
    }
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    bool list_stubs = false;
    std::vector<std::string> paths;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--list") {
            list_stubs = true;
        } else if (arg == "--help" || arg == "-h") {
            std::printf("usage: wrealinspect <pe-file> [<pe-file> ...] [--list]\n");
            return 0;
        } else {
            paths.push_back(arg);
        }
    }
    if (paths.empty()) {
        std::fprintf(stderr, "usage: wrealinspect <pe-file> [<pe-file> ...] [--list]\n");
        return 2;
    }
    bool ok = true;
    for (const std::string& path : paths) {
        if (!inspect(path, list_stubs)) {
            ok = false;
        }
        std::printf("\n");
    }
    return ok ? 0 : 1;
}
