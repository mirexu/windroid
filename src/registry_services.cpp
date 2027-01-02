// Handle-based registry service: opaque handles, path/name policy, the seeded
// smss boot profile, and the pure-tree backing store. Guest ABI decoding lives
// in src/registry_syscalls.cpp.
//
// This file deliberately contains no Android or Windows dependency and does not
// touch the host probe.

#include "windroid/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace windroid {
namespace {

char16_t ascii_fold(char16_t ch) noexcept {
    return (ch >= u'A' && ch <= u'Z') ? static_cast<char16_t>(ch - u'A' + u'a') : ch;
}

bool ascii_iequal(std::u16string_view a, std::u16string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_fold(a[i]) != ascii_fold(b[i])) {
            return false;
        }
    }
    return true;
}

bool valid_key_component(std::u16string_view name) noexcept {
    if (name.empty() || name.size() > kRegistryMaxKeyNameLength) {
        return false;
    }
    if (name == u"." || name == u"..") {
        return false;
    }
    for (const char16_t ch : name) {
        if (ch == u'\\' || ch == u'\0') {
            return false;
        }
    }
    return true;
}

// UTF-16LE bytes including the REG_SZ terminating NUL, matching what the probe
// emitted for the synthesized processor identity strings.
std::vector<std::byte> reg_sz_bytes(std::u16string_view text) {
    std::vector<std::byte> bytes((text.size() + 1) * 2);
    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::uint16_t unit = static_cast<std::uint16_t>(text[i]);
        bytes[2 * i] = static_cast<std::byte>(unit & 0xFFu);
        bytes[2 * i + 1] = static_cast<std::byte>((unit >> 8) & 0xFFu);
    }
    return bytes;
}

struct ParsedPath {
    std::uint32_t status = kStatusSuccess;
    bool absolute = false;
    std::vector<std::u16string_view> components;
};

// Service-level path syntax. Absolute paths must begin with the exact
// "\Registry" prefix (ASCII case-insensitive). Relative paths are split the
// same way but have no prefix; whether a live root handle exists is checked by
// the caller. Empty components, "." and ".." are invalid; no normalisation is
// performed. The whole path is validated before the caller mutates anything.
ParsedPath parse_service_path(std::u16string_view path, std::size_t max_depth) {
    ParsedPath parsed;
    if (path.empty()) {
        parsed.status = kStatusObjectNameInvalid;
        return parsed;
    }
    std::u16string_view rest = path;
    if (path[0] == u'\\') {
        parsed.absolute = true;
        constexpr std::u16string_view prefix = u"Registry";
        if (path.size() < 1 + prefix.size() ||
            !ascii_iequal(path.substr(1, prefix.size()), prefix)) {
            parsed.status = kStatusObjectNameInvalid;
            return parsed;
        }
        if (path.size() == 1 + prefix.size()) {
            rest = std::u16string_view();
        } else {
            if (path[1 + prefix.size()] != u'\\') {
                parsed.status = kStatusObjectNameInvalid;
                return parsed;
            }
            rest = path.substr(2 + prefix.size());
            if (rest.empty()) {
                parsed.status = kStatusObjectNameInvalid;
                return parsed;
            }
        }
    }
    if (!rest.empty()) {
        std::size_t start = 0;
        for (;;) {
            const std::size_t separator = rest.find(u'\\', start);
            const std::u16string_view component =
                separator == std::u16string_view::npos
                    ? rest.substr(start)
                    : rest.substr(start, separator - start);
            if (!valid_key_component(component)) {
                parsed.status = kStatusObjectNameInvalid;
                parsed.components.clear();
                return parsed;
            }
            parsed.components.push_back(component);
            if (separator == std::u16string_view::npos) {
                break;
            }
            start = separator + 1;
        }
    }
    if (parsed.components.size() > max_depth) {
        parsed.status = kStatusObjectNameInvalid;
        parsed.components.clear();
        return parsed;
    }
    return parsed;
}

}  // namespace

namespace detail {

void seed_registry_smss_boot_profile(RegistryKeyTree& tree) {
    const std::u16string_view session_manager =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager";
    const std::u16string_view processor =
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0";

    // Creating the two deep paths also creates all ancestors. Every call is
    // subject to the tree's depth and value-data limits (the default profile
    // fits; a custom tiny tree may be only partially seeded).
    const std::u16string_view keys[] = {
        session_manager,
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Environment",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Memory Management",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\DOS Devices",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\KnownDlls",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems",
        processor,
    };
    for (const std::u16string_view key : keys) {
        tree.create_path(key);
    }

    auto add_string = [&tree, &processor](std::u16string_view name, std::u16string_view text) {
        const std::optional<RegistryKeyId> key = tree.resolve_path(processor);
        if (!key.has_value()) {
            return;
        }
        RegistryValue value;
        value.type = kRegSz;
        value.data = reg_sz_bytes(text);
        tree.set_value(*key, name, std::move(value));
    };
    add_string(u"Identifier", u"ARMv8 (64-bit) Family 8 Model 0 Stepping 0");
    add_string(u"VendorIdentifier", u"ARM");
    add_string(u"ProcessorNameString", u"WinDroid Virtual ARM64 Processor");
}

}  // namespace detail

struct RegistryServices::Impl {
    struct Entry {
        RegistryKeyId key = kInvalidRegistryKey;
        std::uint32_t access = 0;
    };

    Options options;
    RegistryKeyTree tree;
    std::unordered_map<std::uint64_t, Entry> handles;
    std::uint64_t next_handle = kRegistryHandleBase;

    explicit Impl(const Options& requested)
        : options(requested),
          tree(requested.max_key_depth, requested.max_value_bytes, false),
          next_handle(requested.first_handle) {
        if (options.seed_smss_boot_profile) {
            detail::seed_registry_smss_boot_profile(tree);
        }
    }

    // Allocates the next free handle value; closed values are never reused.
    std::uint64_t allocate(RegistryKeyId key, std::uint32_t access) {
        const std::uint64_t handle = next_handle;
        next_handle += 4;
        handles.emplace(handle, Entry{key, access});
        return handle;
    }

    const Entry* find(std::uint64_t handle) const noexcept {
        const auto it = handles.find(handle);
        return it == handles.end() ? nullptr : &it->second;
    }

    Entry* find(std::uint64_t handle) noexcept {
        const auto it = handles.find(handle);
        return it == handles.end() ? nullptr : &it->second;
    }
};

RegistryServices::RegistryServices() : RegistryServices(Options{}) {}

RegistryServices::RegistryServices(const Options& options)
    : impl_(std::make_unique<Impl>(options)) {}

RegistryServices::~RegistryServices() = default;
RegistryServices::RegistryServices(RegistryServices&&) noexcept = default;
RegistryServices& RegistryServices::operator=(RegistryServices&&) noexcept = default;

RegistryKeyTree& RegistryServices::tree() noexcept {
    return impl_->tree;
}

const RegistryKeyTree& RegistryServices::tree() const noexcept {
    return impl_->tree;
}

std::size_t RegistryServices::max_name_bytes() const noexcept {
    return impl_->options.max_name_bytes;
}

std::size_t RegistryServices::max_value_bytes() const noexcept {
    return impl_->options.max_value_bytes;
}

std::uint32_t RegistryServices::open_key(std::uint64_t root_directory,
                                         std::u16string_view path,
                                         std::uint32_t desired_access,
                                         std::uint64_t* handle) {
    if (handle == nullptr) {
        return kStatusInvalidParameter;
    }
    const ParsedPath parsed = parse_service_path(path, impl_->options.max_key_depth);
    if (parsed.status != kStatusSuccess) {
        return parsed.status;
    }

    RegistryKeyId key = kInvalidRegistryKey;
    if (parsed.absolute) {
        const std::optional<RegistryKeyId> resolved = impl_->tree.resolve_path(path);
        if (!resolved.has_value()) {
            return kStatusObjectNameNotFound;
        }
        key = *resolved;
    } else {
        const Impl::Entry* root = impl_->find(root_directory);
        if (root == nullptr) {
            return kStatusObjectNameNotFound;
        }
        RegistryKeyId current = root->key;
        bool missing = false;
        for (const std::u16string_view component : parsed.components) {
            const RegistryKeyId child = impl_->tree.find_key(current, component);
            if (child == kInvalidRegistryKey) {
                missing = true;
                break;
            }
            current = child;
        }
        if (missing) {
            return kStatusObjectNameNotFound;
        }
        key = current;
    }

    *handle = impl_->allocate(key, desired_access);
    return kStatusSuccess;
}

std::uint32_t RegistryServices::create_key(std::uint64_t root_directory,
                                           std::u16string_view path,
                                           std::uint32_t desired_access,
                                           std::uint32_t create_options,
                                           std::uint64_t* handle,
                                           std::uint32_t* disposition) {
    if (handle == nullptr) {
        return kStatusInvalidParameter;
    }
    const ParsedPath parsed = parse_service_path(path, impl_->options.max_key_depth);
    if (parsed.status != kStatusSuccess) {
        return parsed.status;
    }

    // Creating "\Registry" itself just opens the always-present root.
    if (parsed.absolute && parsed.components.empty()) {
        *handle = impl_->allocate(impl_->tree.root(), desired_access);
        if (disposition != nullptr) {
            *disposition = kRegistryOpenedExistingKey;
        }
        return kStatusSuccess;
    }

    RegistryKeyId parent = kInvalidRegistryKey;
    if (parsed.absolute) {
        parent = impl_->tree.root();
    } else {
        const Impl::Entry* root = impl_->find(root_directory);
        if (root == nullptr) {
            return kStatusObjectPathNotFound;
        }
        parent = root->key;
    }

    // Walk every component except the leaf; NtCreateKey never creates
    // intermediates, so a missing parent path is OBJECT_PATH_NOT_FOUND.
    for (std::size_t i = 0; i + 1 < parsed.components.size(); ++i) {
        const RegistryKeyId child = impl_->tree.find_key(parent, parsed.components[i]);
        if (child == kInvalidRegistryKey) {
            return kStatusObjectPathNotFound;
        }
        parent = child;
    }

    const RegistryKeyFlags flags =
        static_cast<RegistryKeyFlags>(create_options &
                                      static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));
    bool created = false;
    const RegistryKeyId key =
        impl_->tree.create_key(parent, parsed.components.back(), flags, &created);
    if (key == kInvalidRegistryKey) {
        // Parent exists and syntax/components were validated, so this can only
        // be the depth limit; the tree was not mutated.
        return kStatusObjectNameInvalid;
    }

    *handle = impl_->allocate(key, desired_access);
    if (disposition != nullptr) {
        *disposition = created ? kRegistryCreatedNewKey : kRegistryOpenedExistingKey;
    }
    return kStatusSuccess;
}

std::uint32_t RegistryServices::set_value(std::uint64_t handle, std::u16string_view name,
                                          std::uint32_t type,
                                          std::span<const std::byte> data) {
    const Impl::Entry* entry = impl_->find(handle);
    if (entry == nullptr) {
        return kStatusInvalidHandle;
    }
    if (name.size() > kRegistryMaxValueNameLength ||
        data.size() > impl_->options.max_value_bytes) {
        return kStatusInvalidParameter;
    }
    RegistryValue value;
    value.type = type;
    value.data.resize(data.size());
    if (!data.empty()) {
        std::memcpy(value.data.data(), data.data(), data.size());
    }
    if (!impl_->tree.set_value(entry->key, name, std::move(value))) {
        return kStatusInvalidParameter;
    }
    return kStatusSuccess;
}

std::uint32_t RegistryServices::delete_value(std::uint64_t handle, std::u16string_view name) {
    const Impl::Entry* entry = impl_->find(handle);
    if (entry == nullptr) {
        return kStatusInvalidHandle;
    }
    if (name.size() > kRegistryMaxValueNameLength) {
        return kStatusInvalidParameter;
    }
    if (!impl_->tree.delete_value(entry->key, name)) {
        return kStatusObjectNameNotFound;
    }
    return kStatusSuccess;
}

std::uint32_t RegistryServices::query_value(std::uint64_t handle, std::u16string_view name,
                                            const RegistryValue** value) const noexcept {
    const Impl::Entry* entry = impl_->find(handle);
    if (entry == nullptr) {
        return kStatusInvalidHandle;
    }
    if (value == nullptr || name.size() > kRegistryMaxValueNameLength) {
        return kStatusInvalidParameter;
    }
    const RegistryValue* found = impl_->tree.find_value(entry->key, name);
    if (found == nullptr) {
        return kStatusObjectNameNotFound;
    }
    *value = found;
    return kStatusSuccess;
}

std::uint32_t RegistryServices::enumerate_value(std::uint64_t handle, std::size_t index,
                                                std::u16string_view* name,
                                                const RegistryValue** value) const noexcept {
    const Impl::Entry* entry = impl_->find(handle);
    if (entry == nullptr) {
        return kStatusInvalidHandle;
    }
    if (name == nullptr || value == nullptr) {
        return kStatusInvalidParameter;
    }
    if (index >= impl_->tree.value_count(entry->key)) {
        return kStatusNoMoreEntries;
    }
    if (!impl_->tree.value_at(entry->key, index, name, value)) {
        return kStatusNoMoreEntries;
    }
    return kStatusSuccess;
}

bool RegistryServices::duplicate_handle(std::uint64_t source, std::uint64_t* duplicate) {
    if (duplicate == nullptr) {
        return false;
    }
    const Impl::Entry* entry = impl_->find(source);
    if (entry == nullptr) {
        return false;
    }
    *duplicate = impl_->allocate(entry->key, entry->access);
    return true;
}

bool RegistryServices::close_handle(std::uint64_t handle) noexcept {
    return impl_->handles.erase(handle) != 0;
}

bool RegistryServices::is_handle(std::uint64_t handle) const noexcept {
    return impl_->find(handle) != nullptr;
}

std::size_t RegistryServices::handle_count() const noexcept {
    return impl_->handles.size();
}

void RegistryServices::close_all() noexcept {
    impl_->handles.clear();
}

}  // namespace windroid
