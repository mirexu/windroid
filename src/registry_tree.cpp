// Pure in-memory registry key/value tree: nodes, validated path walking,
// ASCII case-insensitive lookup, verbatim values, and sorted enumeration.
// No handle table, guest memory, Android or Windows dependency lives here.

#include "windroid/registry.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace windroid {
namespace {

char16_t ascii_fold(char16_t ch) noexcept {
    return (ch >= u'A' && ch <= u'Z') ? static_cast<char16_t>(ch - u'A' + u'a') : ch;
}

// ASCII-only case-insensitive comparison; every non-ASCII code unit is exact.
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

// Direct key-child name: one component, never a separator or a dot component.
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

struct PathScan {
    bool valid = false;
    std::u16string_view rest;  // components below "\Registry"; empty for the root
    std::size_t count = 0;
};

// Syntax check for an absolute path. Requires the exact "\Registry" root prefix
// (ASCII case-insensitive), then zero or more "\component" segments. Empty
// components, "." and "..", over-long components and a non-Registry root are
// invalid. No allocation, so resolve_path's noexcept contract is honest.
PathScan scan_absolute_path(std::u16string_view path) noexcept {
    PathScan scan;
    constexpr std::u16string_view prefix = u"Registry";
    if (path.size() < 1 + prefix.size() || path[0] != u'\\') {
        return scan;
    }
    if (!ascii_iequal(path.substr(1, prefix.size()), prefix)) {
        return scan;
    }
    if (path.size() == 1 + prefix.size()) {
        scan.valid = true;  // "\Registry"
        return scan;
    }
    if (path[1 + prefix.size()] != u'\\') {
        return scan;  // e.g. "\RegistryX"
    }
    const std::u16string_view rest = path.substr(2 + prefix.size());
    if (rest.empty()) {
        return scan;  // trailing separator after "\Registry"
    }
    std::size_t start = 0;
    std::size_t count = 0;
    for (;;) {
        const std::size_t separator = rest.find(u'\\', start);
        const std::u16string_view component =
            separator == std::u16string_view::npos ? rest.substr(start)
                                                   : rest.substr(start, separator - start);
        if (!valid_key_component(component)) {
            return scan;
        }
        ++count;
        if (separator == std::u16string_view::npos) {
            break;
        }
        start = separator + 1;
    }
    scan.valid = true;
    scan.rest = rest;
    scan.count = count;
    return scan;
}

// Invokes fn(std::u16string_view) for each already-validated component.
template <typename Fn>
void for_each_component(std::u16string_view rest, Fn&& fn) {
    std::size_t start = 0;
    while (start < rest.size()) {
        const std::size_t separator = rest.find(u'\\', start);
        if (separator == std::u16string_view::npos) {
            fn(rest.substr(start));
            break;
        }
        fn(rest.substr(start, separator - start));
        start = separator + 1;
    }
}

}  // namespace

struct RegistryKeyTree::Impl {
    struct ValueEntry {
        std::u16string name;
        RegistryValue value;
    };

    struct Node {
        std::u16string name;  // original casing
        RegistryKeyId parent = kInvalidRegistryKey;
        std::uint32_t flags = 0;
        std::size_t depth = 0;  // components below the root
        // Children and values are kept in lexicographic order by UTF-16 code
        // units of their names. Lookup is case-insensitive and linear because
        // the raw order is not monotonic under ASCII case folding.
        std::vector<RegistryKeyId> children;
        std::vector<ValueEntry> values;
    };

    std::vector<Node> nodes;
    std::size_t max_depth = kRegistryDefaultMaxKeyDepth;
    std::size_t max_value_bytes = kRegistryDefaultMaxValueBytes;

    Impl(std::size_t depth_limit, std::size_t value_limit)
        : max_depth(depth_limit), max_value_bytes(value_limit) {
        Node root;
        root.name = u"Registry";
        root.parent = kInvalidRegistryKey;
        root.flags = 0;
        root.depth = 0;
        nodes.push_back(std::move(root));
    }

    Node* node(RegistryKeyId id) noexcept {
        if (id == kInvalidRegistryKey || static_cast<std::size_t>(id) > nodes.size()) {
            return nullptr;
        }
        return &nodes[static_cast<std::size_t>(id) - 1];
    }

    const Node* node(RegistryKeyId id) const noexcept {
        if (id == kInvalidRegistryKey || static_cast<std::size_t>(id) > nodes.size()) {
            return nullptr;
        }
        return &nodes[static_cast<std::size_t>(id) - 1];
    }

    RegistryKeyId find_child(const Node& parent, std::u16string_view name) const noexcept {
        for (const RegistryKeyId child : parent.children) {
            if (ascii_iequal(nodes[static_cast<std::size_t>(child) - 1].name, name)) {
                return child;
            }
        }
        return kInvalidRegistryKey;
    }

    std::size_t find_value_index(const Node& key, std::u16string_view name) const noexcept {
        for (std::size_t i = 0; i < key.values.size(); ++i) {
            if (ascii_iequal(key.values[i].name, name)) {
                return i;
            }
        }
        return key.values.size();
    }
};

RegistryKeyTree::RegistryKeyTree()
    : RegistryKeyTree(kRegistryDefaultMaxKeyDepth, kRegistryDefaultMaxValueBytes, true) {}

RegistryKeyTree::RegistryKeyTree(std::size_t max_key_depth, std::size_t max_value_bytes,
                                 bool seed_smss_boot_profile)
    : impl_(std::make_unique<Impl>(max_key_depth, max_value_bytes)) {
    if (seed_smss_boot_profile) {
        detail::seed_registry_smss_boot_profile(*this);
    }
}

RegistryKeyTree::~RegistryKeyTree() = default;
RegistryKeyTree::RegistryKeyTree(RegistryKeyTree&&) noexcept = default;
RegistryKeyTree& RegistryKeyTree::operator=(RegistryKeyTree&&) noexcept = default;

RegistryKeyId RegistryKeyTree::root() const noexcept {
    return 1;
}

RegistryKeyId RegistryKeyTree::create_key(RegistryKeyId parent, std::u16string_view name,
                                          RegistryKeyFlags flags, bool* created) {
    if (created != nullptr) {
        *created = false;
    }
    Impl::Node* parent_node = impl_->node(parent);
    if (parent_node == nullptr || !valid_key_component(name)) {
        return kInvalidRegistryKey;
    }
    const RegistryKeyId existing = impl_->find_child(*parent_node, name);
    if (existing != kInvalidRegistryKey) {
        return existing;
    }
    if (parent_node->depth + 1 > impl_->max_depth) {
        return kInvalidRegistryKey;
    }

    // Compute the sorted insertion position before `nodes` may reallocate.
    const std::size_t insert_at = static_cast<std::size_t>(std::lower_bound(
        parent_node->children.begin(), parent_node->children.end(), name,
        [this](RegistryKeyId id, std::u16string_view candidate) {
            return std::u16string_view(impl_->nodes[static_cast<std::size_t>(id) - 1].name) <
                   candidate;
        }) - parent_node->children.begin());

    Impl::Node node;
    node.name = std::u16string(name);
    node.parent = parent;
    node.flags = static_cast<std::uint32_t>(flags) &
                 static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key);
    node.depth = parent_node->depth + 1;
    impl_->nodes.push_back(std::move(node));
    const RegistryKeyId id = static_cast<RegistryKeyId>(impl_->nodes.size());
    Impl::Node& inserted_parent = impl_->nodes[static_cast<std::size_t>(parent) - 1];
    inserted_parent.children.insert(inserted_parent.children.begin() +
                                        static_cast<std::ptrdiff_t>(insert_at),
                                    id);
    if (created != nullptr) {
        *created = true;
    }
    return id;
}

RegistryKeyId RegistryKeyTree::create_path(std::u16string_view absolute_path,
                                           RegistryKeyFlags flags) {
    const PathScan scan = scan_absolute_path(absolute_path);
    if (!scan.valid || scan.count > impl_->max_depth) {
        return kInvalidRegistryKey;
    }
    RegistryKeyId current = root();
    bool ok = true;
    for_each_component(scan.rest, [&](std::u16string_view component) {
        if (!ok) {
            return;
        }
        Impl::Node* parent = impl_->node(current);
        RegistryKeyId child = impl_->find_child(*parent, component);
        if (child == kInvalidRegistryKey) {
            child = create_key(current, component, flags, nullptr);
            if (child == kInvalidRegistryKey) {
                ok = false;
                return;
            }
        }
        current = child;
    });
    return ok ? current : kInvalidRegistryKey;
}

RegistryKeyId RegistryKeyTree::find_key(RegistryKeyId parent,
                                        std::u16string_view name) const noexcept {
    const Impl::Node* parent_node = impl_->node(parent);
    if (parent_node == nullptr || !valid_key_component(name)) {
        return kInvalidRegistryKey;
    }
    return impl_->find_child(*parent_node, name);
}

std::optional<RegistryKeyId> RegistryKeyTree::resolve_path(
    std::u16string_view absolute_path) const noexcept {
    const PathScan scan = scan_absolute_path(absolute_path);
    if (!scan.valid || scan.count > impl_->max_depth) {
        return std::nullopt;
    }
    RegistryKeyId current = root();
    bool missing = false;
    for_each_component(scan.rest, [&](std::u16string_view component) {
        if (missing) {
            return;
        }
        const Impl::Node* parent = impl_->node(current);
        const RegistryKeyId child = impl_->find_child(*parent, component);
        if (child == kInvalidRegistryKey) {
            missing = true;
            return;
        }
        current = child;
    });
    if (missing) {
        return std::nullopt;
    }
    return current;
}

bool RegistryKeyTree::set_value(RegistryKeyId key, std::u16string_view name, RegistryValue value) {
    Impl::Node* node = impl_->node(key);
    if (node == nullptr || name.size() > kRegistryMaxValueNameLength ||
        value.data.size() > impl_->max_value_bytes) {
        return false;
    }
    const std::size_t existing = impl_->find_value_index(*node, name);
    if (existing < node->values.size()) {
        node->values[existing].value = std::move(value);
        return true;
    }
    const std::size_t insert_at = static_cast<std::size_t>(std::lower_bound(
        node->values.begin(), node->values.end(), name,
        [](const Impl::ValueEntry& entry, std::u16string_view candidate) {
            return std::u16string_view(entry.name) < candidate;
        }) - node->values.begin());
    Impl::ValueEntry entry;
    entry.name = std::u16string(name);
    entry.value = std::move(value);
    node->values.insert(node->values.begin() + static_cast<std::ptrdiff_t>(insert_at),
                        std::move(entry));
    return true;
}

bool RegistryKeyTree::delete_value(RegistryKeyId key, std::u16string_view name) noexcept {
    Impl::Node* node = impl_->node(key);
    if (node == nullptr || name.size() > kRegistryMaxValueNameLength) {
        return false;
    }
    const std::size_t index = impl_->find_value_index(*node, name);
    if (index >= node->values.size()) {
        return false;
    }
    node->values.erase(node->values.begin() + static_cast<std::ptrdiff_t>(index));
    return true;
}

const RegistryValue* RegistryKeyTree::find_value(RegistryKeyId key,
                                                 std::u16string_view name) const noexcept {
    const Impl::Node* node = impl_->node(key);
    if (node == nullptr || name.size() > kRegistryMaxValueNameLength) {
        return nullptr;
    }
    const std::size_t index = impl_->find_value_index(*node, name);
    if (index >= node->values.size()) {
        return nullptr;
    }
    return &node->values[index].value;
}

bool RegistryKeyTree::value_at(RegistryKeyId key, std::size_t index, std::u16string_view* name,
                               const RegistryValue** value) const noexcept {
    const Impl::Node* node = impl_->node(key);
    if (node == nullptr || name == nullptr || value == nullptr || index >= node->values.size()) {
        return false;
    }
    *name = node->values[index].name;
    *value = &node->values[index].value;
    return true;
}

std::size_t RegistryKeyTree::value_count(RegistryKeyId key) const noexcept {
    const Impl::Node* node = impl_->node(key);
    return node == nullptr ? 0 : node->values.size();
}

bool RegistryKeyTree::key_info(RegistryKeyId key, RegistryKeyInfo* info) const noexcept {
    const Impl::Node* node = impl_->node(key);
    if (node == nullptr || info == nullptr) {
        return false;
    }
    info->name = node->name;
    info->flags = node->flags;
    info->subkey_count = node->children.size();
    info->value_count = node->values.size();
    return true;
}

}  // namespace windroid
