// Unit tests for the pure RegistryKeyTree: seeding, case-insensitive lookup,
// path validation, limits, verbatim values, sorted enumeration and the
// REG_OPTION_VOLATILE flag bit.

#include "framework.hpp"

#include "windroid/registry.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace windroid;

namespace {

std::vector<std::byte> utf16le(std::u16string_view text, bool with_nul = false) {
    const std::size_t units = text.size() + (with_nul ? 1 : 0);
    std::vector<std::byte> bytes(units * 2);
    for (std::size_t i = 0; i < text.size(); ++i) {
        const std::uint16_t unit = static_cast<std::uint16_t>(text[i]);
        bytes[2 * i] = static_cast<std::byte>(unit & 0xFFu);
        bytes[2 * i + 1] = static_cast<std::byte>((unit >> 8) & 0xFFu);
    }
    return bytes;
}

RegistryValue make_value(std::uint32_t type, std::vector<std::byte> data) {
    RegistryValue value;
    value.type = type;
    value.data = std::move(data);
    return value;
}

}  // namespace

WD_TEST(registry_tree_seeds_smss_boot_profile) {
    RegistryKeyTree tree;

    WD_CHECK(tree.root() != kInvalidRegistryKey);
    RegistryKeyInfo info;
    WD_CHECK(tree.key_info(tree.root(), &info));
    WD_CHECK(info.name == u"Registry");
    WD_CHECK_EQ(info.flags, 0u);
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});
    WD_CHECK_EQ(info.value_count, std::size_t{0});

    const std::u16string_view session_manager =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager";
    const std::u16string_view environment =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Environment";
    const std::u16string_view memory_management =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\Memory Management";
    const std::u16string_view dos_devices =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\DOS Devices";
    const std::u16string_view known_dlls =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\KnownDlls";
    const std::u16string_view subsystems =
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems";
    const std::u16string_view processor =
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\0";

    const std::u16string_view openable[] = {
        u"\\Registry",
        u"\\Registry\\Machine",
        u"\\Registry\\Machine\\System",
        u"\\Registry\\Machine\\System\\CurrentControlSet",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control",
        session_manager,
        environment,
        memory_management,
        dos_devices,
        known_dlls,
        subsystems,
        u"\\Registry\\Machine\\Hardware",
        u"\\Registry\\Machine\\Hardware\\Description",
        u"\\Registry\\Machine\\Hardware\\Description\\System",
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor",
        processor,
    };
    for (const std::u16string_view path : openable) {
        WD_CHECK(tree.resolve_path(path).has_value());
    }

    const auto machine = tree.resolve_path(u"\\Registry\\Machine");
    WD_CHECK(machine.has_value());
    if (machine) {
        WD_CHECK(tree.key_info(*machine, &info));
        WD_CHECK(info.name == u"Machine");
        WD_CHECK_EQ(info.subkey_count, std::size_t{2});  // System, Hardware
    }
    const auto control = tree.resolve_path(
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Control");
    WD_CHECK(control.has_value());
    if (control) {
        WD_CHECK(tree.key_info(*control, &info));
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // Session Manager
    }
    const auto sm = tree.resolve_path(session_manager);
    WD_CHECK(sm.has_value());
    if (sm) {
        WD_CHECK(tree.key_info(*sm, &info));
        WD_CHECK(info.name == u"Session Manager");
        WD_CHECK_EQ(info.subkey_count, std::size_t{5});
        WD_CHECK_EQ(info.value_count, std::size_t{0});
    }
    for (const std::u16string_view path :
         {environment, memory_management, dos_devices, known_dlls, subsystems}) {
        const auto key = tree.resolve_path(path);
        WD_CHECK(key.has_value());
        if (key) {
            WD_CHECK(tree.key_info(*key, &info));
            WD_CHECK_EQ(info.subkey_count, std::size_t{0});
            WD_CHECK_EQ(info.value_count, std::size_t{0});
        }
    }

    const auto central_processor = tree.resolve_path(
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor");
    WD_CHECK(central_processor.has_value());
    if (central_processor) {
        WD_CHECK(tree.key_info(*central_processor, &info));
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // only "0"
    }
    const auto processor_key = tree.resolve_path(processor);
    WD_CHECK(processor_key.has_value());
    if (processor_key) {
        WD_CHECK(tree.key_info(*processor_key, &info));
        WD_CHECK(info.name == u"0");
        WD_CHECK_EQ(info.subkey_count, std::size_t{0});
        WD_CHECK_EQ(info.value_count, std::size_t{3});
    }

    struct ExpectedString {
        std::u16string_view name;
        std::u16string_view text;
    };
    const ExpectedString expected[] = {
        {u"Identifier", u"ARMv8 (64-bit) Family 8 Model 0 Stepping 0"},
        {u"VendorIdentifier", u"ARM"},
        {u"ProcessorNameString", u"WinDroid Virtual ARM64 Processor"},
    };
    for (const ExpectedString& item : expected) {
        const RegistryValue* value = tree.find_value(*processor_key, item.name);
        WD_CHECK(value != nullptr);
        if (value != nullptr) {
            WD_CHECK_EQ(value->type, kRegSz);
            // REG_SZ includes the terminating NUL, byte-identical to the probe.
            WD_CHECK(value->data == utf16le(item.text, true));
        }
    }

    // Sorted by UTF-16 code units: Identifier < ProcessorNameString < VendorIdentifier.
    const std::u16string_view sorted_names[] = {
        u"Identifier", u"ProcessorNameString", u"VendorIdentifier"};
    for (std::size_t i = 0; i < 3; ++i) {
        std::u16string_view name;
        const RegistryValue* value = nullptr;
        WD_CHECK(tree.value_at(*processor_key, i, &name, &value));
        WD_CHECK(name == sorted_names[i]);
        WD_CHECK(value != nullptr);
    }

    // Unseeded branches stay absent.
    const std::u16string_view absent[] = {
        u"\\Registry\\User",
        u"\\Registry\\Machine\\Software",
        u"\\Registry\\Machine\\System\\CurrentControlSet\\Services",
        u"\\Registry\\Machine\\Hardware\\Description\\System\\CentralProcessor\\1",
    };
    for (const std::u16string_view path : absent) {
        WD_CHECK(!tree.resolve_path(path).has_value());
    }
}

WD_TEST(registry_tree_creates_and_finds_keys_case_insensitively) {
    RegistryKeyTree tree;

    const RegistryKeyId component =
        tree.create_path(u"\\Registry\\Machine\\Software\\WinDroid\\Component");
    WD_CHECK(component != kInvalidRegistryKey);

    // Path resolution and create_path fold ASCII case and return the same key.
    WD_CHECK_EQ(tree.create_path(u"\\registry\\MACHINE\\software\\windroid\\component"),
                component);
    const auto variant =
        tree.resolve_path(u"\\Registry\\machine\\SOFTWARE\\WinDroid\\COMPONENT");
    WD_CHECK(variant.has_value());
    if (variant) {
        WD_CHECK_EQ(*variant, component);
    }

    const auto win_droid = tree.resolve_path(u"\\Registry\\Machine\\Software\\WinDroid");
    WD_CHECK(win_droid.has_value());
    if (win_droid) {
        WD_CHECK_EQ(tree.find_key(*win_droid, u"COMPONENT"), component);
        WD_CHECK_EQ(tree.find_key(*win_droid, u"CoMpOnEnT"), component);
        WD_CHECK_EQ(tree.find_key(*win_droid, u"Missing"), kInvalidRegistryKey);

        RegistryKeyInfo info;
        WD_CHECK(tree.key_info(*win_droid, &info));
        WD_CHECK(info.name == u"WinDroid");  // original casing preserved
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});
    }

    RegistryKeyInfo info;
    WD_CHECK(tree.key_info(component, &info));
    WD_CHECK(info.name == u"Component");
    WD_CHECK_EQ(info.subkey_count, std::size_t{0});

    const auto software = tree.resolve_path(u"\\Registry\\Machine\\Software");
    WD_CHECK(software.has_value());
    if (software) {
        WD_CHECK(tree.key_info(*software, &info));
        WD_CHECK(info.name == u"Software");
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // WinDroid
    }
    const auto machine = tree.resolve_path(u"\\Registry\\Machine");
    WD_CHECK(machine.has_value());
    if (machine) {
        WD_CHECK(tree.key_info(*machine, &info));
        WD_CHECK_EQ(info.subkey_count, std::size_t{3});  // System, Hardware, Software
    }
    WD_CHECK(tree.key_info(tree.root(), &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // Machine

    bool created = false;
    const RegistryKeyId leaf =
        tree.create_key(component, u"Leaf", RegistryKeyFlags::none, &created);
    WD_CHECK(leaf != kInvalidRegistryKey);
    WD_CHECK(created);
    WD_CHECK(tree.key_info(leaf, &info));
    WD_CHECK(info.name == u"Leaf");

    // Re-creating an existing child reports created == false and keeps its id,
    // original name and flags.
    created = true;
    const RegistryKeyId leaf_again =
        tree.create_key(component, u"LEAF", RegistryKeyFlags::volatile_key, &created);
    WD_CHECK_EQ(leaf_again, leaf);
    WD_CHECK(!created);
    WD_CHECK(tree.key_info(leaf, &info));
    WD_CHECK(info.name == u"Leaf");
    WD_CHECK_EQ(info.flags, 0u);

    WD_CHECK(tree.key_info(component, &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});

    // Existing prefixes are reused, never duplicated, whatever the casing.
    WD_CHECK_EQ(tree.create_path(u"\\REGISTRY\\machine\\SOFTWARE\\windroid\\COMPONENT\\Leaf"),
                leaf);
    WD_CHECK_EQ(tree.create_path(u"\\Registry\\Machine\\Software\\WinDroid\\Component"),
                component);
    WD_CHECK(tree.key_info(component, &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});
    WD_CHECK(tree.key_info(tree.root(), &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});
}

WD_TEST(registry_tree_rejects_malformed_and_missing_paths) {
    RegistryKeyTree tree;

    const auto machine = tree.resolve_path(u"\\Registry\\Machine");
    WD_CHECK(machine.has_value());
    RegistryKeyInfo root_before;
    RegistryKeyInfo machine_before;
    WD_CHECK(tree.key_info(tree.root(), &root_before));
    WD_CHECK(tree.key_info(*machine, &machine_before));

    const std::u16string_view invalid[] = {
        u"Machine\\System",                       // relative path
        u"",                                      // empty
        u"\\Registry\\",                          // trailing separator after root
        u"\\Registry\\Machine\\",                 // trailing separator
        u"\\Registry\\Machine\\\\NewKey",         // empty component
        u"\\Registry\\Machine\\.\\NewKey",        // dot component
        u"\\Registry\\Machine\\..\\Machine",      // dot-dot component
        u"\\Registry\\Machine\\NewKey\\..",       // dot-dot at the end
        u"\\Machine\\System",                     // not rooted at \Registry
        u"\\RegistryX\\Machine",                  // prefix is not exactly Registry
        u"Registry\\Machine",                     // missing leading backslash
        u"\\Registry\\Machine\\NewKey\\",
    };
    for (const std::u16string_view path : invalid) {
        WD_CHECK_EQ(tree.create_path(path), kInvalidRegistryKey);
        WD_CHECK(!tree.resolve_path(path).has_value());
    }

    // Unknown leaf under a valid path is simply absent.
    WD_CHECK(!tree.resolve_path(u"\\Registry\\Machine\\NoSuchKey").has_value());
    WD_CHECK_EQ(tree.find_key(*machine, u"NoSuchKey"), kInvalidRegistryKey);

    // The exact root path is valid and returns the root.
    WD_CHECK_EQ(tree.create_path(u"\\Registry"), tree.root());
    WD_CHECK(tree.resolve_path(u"\\Registry").has_value());

    // Invalid attempts above, including the partially valid prefix of the
    // trailing-slash path, must not have created anything.
    WD_CHECK(!tree.resolve_path(u"\\Registry\\Machine\\NewKey").has_value());
    WD_CHECK(!tree.resolve_path(u"\\Registry\\Machine\\Fresh").has_value());
    WD_CHECK_EQ(tree.create_path(u"\\Registry\\Machine\\Fresh\\Sub\\"), kInvalidRegistryKey);
    WD_CHECK(!tree.resolve_path(u"\\Registry\\Machine\\Fresh").has_value());

    RegistryKeyInfo root_after;
    RegistryKeyInfo machine_after;
    WD_CHECK(tree.key_info(tree.root(), &root_after));
    WD_CHECK(tree.key_info(*machine, &machine_after));
    WD_CHECK_EQ(root_after.subkey_count, root_before.subkey_count);
    WD_CHECK_EQ(machine_after.subkey_count, machine_before.subkey_count);
    WD_CHECK_EQ(machine_after.value_count, machine_before.value_count);
}

WD_TEST(registry_tree_enforces_name_and_depth_limits) {
    // Custom limits: depth 3 components below \Registry, 8-byte value data, no seed.
    RegistryKeyTree tree(3, 8, false);
    const RegistryKeyId root = tree.root();

    // Depth exactly 3 is allowed.
    const RegistryKeyId current = tree.create_path(u"\\Registry\\Machine\\System\\Current");
    WD_CHECK(current != kInvalidRegistryKey);

    // Depth 4 is rejected as a whole, with no partial creation.
    WD_CHECK_EQ(tree.create_path(u"\\Registry\\Machine\\System\\Current\\TooDeep"),
                kInvalidRegistryKey);
    RegistryKeyInfo info;
    WD_CHECK(tree.key_info(current, &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{0});
    WD_CHECK_EQ(tree.create_key(current, u"TooDeep"), kInvalidRegistryKey);
    WD_CHECK_EQ(tree.create_path(u"\\Registry"), root);  // the root itself is always depth 0

    // Key component limits: 255 accepted, 256 rejected.
    const std::u16string too_long_key(256, u'k');
    const std::u16string max_key(255, u'k');
    WD_CHECK_EQ(tree.create_key(root, too_long_key), kInvalidRegistryKey);
    WD_CHECK(tree.key_info(root, &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // only Machine

    const RegistryKeyId long_key = tree.create_key(root, max_key);
    WD_CHECK(long_key != kInvalidRegistryKey);
    WD_CHECK(tree.key_info(long_key, &info));
    WD_CHECK(info.name == max_key);
    WD_CHECK(tree.key_info(root, &info));
    WD_CHECK_EQ(info.subkey_count, std::size_t{2});  // Machine, 255-unit key

    const std::u16string overlong_path =
        std::u16string(u"\\Registry\\Machine\\") + too_long_key;
    WD_CHECK_EQ(tree.create_path(overlong_path), kInvalidRegistryKey);
    WD_CHECK(!tree.resolve_path(overlong_path).has_value());
    const auto machine = tree.resolve_path(u"\\Registry\\Machine");
    WD_CHECK(machine.has_value());
    if (machine) {
        WD_CHECK(tree.key_info(*machine, &info));
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});  // only System
    }

    // Empty key components are invalid.
    WD_CHECK_EQ(tree.create_key(root, u""), kInvalidRegistryKey);
    WD_CHECK_EQ(tree.create_path(u"\\Registry\\"), kInvalidRegistryKey);
    WD_CHECK_EQ(tree.create_path(u"\\Registry\\Machine\\"), kInvalidRegistryKey);

    // Value name limits: 16383 accepted as a key name?  No: 16384 rejected for
    // values, 16383 accepted; empty name is the default value.
    const RegistryValue dword = make_value(
        kRegDword, {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}});
    const std::u16string overlong_value_name(16384, u'v');
    const std::u16string max_value_name(16383, u'v');
    WD_CHECK(!tree.set_value(root, overlong_value_name, dword));
    WD_CHECK_EQ(tree.value_count(root), std::size_t{0});

    WD_CHECK(tree.set_value(root, max_value_name, dword));
    WD_CHECK_EQ(tree.value_count(root), std::size_t{1});
    WD_CHECK(tree.find_value(root, max_value_name) != nullptr);

    WD_CHECK(tree.set_value(root, u"", make_value(
                                         kRegDword,
                                         {std::byte{7}, std::byte{0}, std::byte{0}, std::byte{0}})));
    WD_CHECK_EQ(tree.value_count(root), std::size_t{2});
    const RegistryValue* default_value = tree.find_value(root, u"");
    WD_CHECK(default_value != nullptr);
    if (default_value != nullptr) {
        WD_CHECK_EQ(default_value->data.size(), std::size_t{4});
        WD_CHECK(default_value->data[0] == std::byte{7});
    }

    // Value data limit: 8 bytes accepted, 9 rejected, an existing value survives
    // a rejected replacement unchanged.
    std::vector<std::byte> eight_bytes(8, std::byte{0x5A});
    WD_CHECK(tree.set_value(root, u"Keep", make_value(kRegBinary, eight_bytes)));
    WD_CHECK_EQ(tree.value_count(root), std::size_t{3});

    std::vector<std::byte> nine_bytes(9, std::byte{0x5A});
    WD_CHECK(!tree.set_value(root, u"Keep", make_value(kRegBinary, nine_bytes)));
    WD_CHECK_EQ(tree.value_count(root), std::size_t{3});
    const RegistryValue* kept = tree.find_value(root, u"Keep");
    WD_CHECK(kept != nullptr);
    if (kept != nullptr) {
        WD_CHECK_EQ(kept->type, kRegBinary);
        WD_CHECK_EQ(kept->data.size(), std::size_t{8});
        for (const std::byte value : kept->data) {
            WD_CHECK(value == std::byte{0x5A});
        }
    }

    // Invalid key ids are harmless.
    WD_CHECK(!tree.set_value(kInvalidRegistryKey, u"X", dword));
    WD_CHECK(!tree.set_value(9999, u"X", dword));
    WD_CHECK_EQ(tree.value_count(kInvalidRegistryKey), std::size_t{0});
}

WD_TEST(registry_tree_round_trips_values_verbatim) {
    RegistryKeyTree tree;
    const RegistryKeyId key = tree.create_path(u"\\Registry\\Machine\\ValueTypes");
    WD_CHECK(key != kInvalidRegistryKey);

    // Embedded NULs and non-ASCII UTF-16 survive untouched.
    const std::vector<std::byte> string_data = utf16le(u"Wi\u00F1droid\u4E2D", true);
    const std::u16string expand_text = u"%SystemRoot%\\System32";
    const std::vector<std::byte> expand_data = utf16le(expand_text, true);
    const std::vector<std::byte> multi_data =
        utf16le(std::u16string_view(u"one\0two\0", 8), true);
    const std::vector<std::byte> binary_data = {
        std::byte{0x00}, std::byte{0xFF}, std::byte{0x10}, std::byte{0x7F}, std::byte{0x80}};
    const std::vector<std::byte> dword_data = {
        std::byte{0x78}, std::byte{0x56}, std::byte{0x34}, std::byte{0x12}};
    const std::vector<std::byte> big_endian_data = {
        std::byte{0x12}, std::byte{0x34}, std::byte{0x56}, std::byte{0x78}};
    const std::vector<std::byte> qword_data = {
        std::byte{0xEF}, std::byte{0xCD}, std::byte{0xAB}, std::byte{0x89},
        std::byte{0x67}, std::byte{0x45}, std::byte{0x23}, std::byte{0x01}};
    const std::vector<std::byte> unknown_data = {
        std::byte{0x01}, std::byte{0x02}, std::byte{0x03}};

    struct Case {
        std::u16string_view name;
        std::u16string_view lookup;
        std::uint32_t type;
        std::vector<std::byte> data;
    };
    const Case cases[] = {
        {u"NoneValue", u"nonevalue", kRegNone, {}},
        {u"StringValue", u"stringvalue", kRegSz, string_data},
        {u"ExpandValue", u"expandvalue", kRegExpandSz, expand_data},
        {u"BinaryValue", u"BINARYVALUE", kRegBinary, binary_data},
        {u"DwordValue", u"dwordvalue", kRegDword, dword_data},
        {u"BigEndianValue", u"bigendianvalue", kRegDwordBigEndian, big_endian_data},
        {u"QwordValue", u"qwordvalue", kRegQword, qword_data},
        {u"MultiValue", u"multivalue", kRegMultiSz, multi_data},
        {u"UnknownType", u"unknowntype", 0x12345678u, unknown_data},
    };
    for (const Case& item : cases) {
        WD_CHECK(tree.set_value(key, item.name, make_value(item.type, item.data)));
    }

    for (const Case& item : cases) {
        const RegistryValue* found = tree.find_value(key, item.lookup);
        WD_CHECK(found != nullptr);
        if (found != nullptr) {
            WD_CHECK_EQ(found->type, item.type);
            WD_CHECK(found->data == item.data);
            WD_CHECK_EQ(found->data.size(), item.data.size());
        }
    }

    // REG_EXPAND_SZ is stored as-is: no environment expansion happens.
    const RegistryValue* expand = tree.find_value(key, u"ExpandValue");
    WD_CHECK(expand != nullptr);
    if (expand != nullptr) {
        WD_CHECK(expand->type == kRegExpandSz);
        WD_CHECK(expand->data == expand_data);
        WD_CHECK(!(expand->data == utf16le(u"%SystemRoot%\\System32\\drivers", true)));
    }

    // The default (empty-name) value is distinct from a named "Default" value.
    WD_CHECK(tree.set_value(key, u"", make_value(
                                         kRegDword,
                                         {std::byte{1}, std::byte{0}, std::byte{0}, std::byte{0}})));
    WD_CHECK(tree.set_value(key, u"Default", make_value(kRegSz, utf16le(u"named", true))));
    const RegistryValue* default_value = tree.find_value(key, u"");
    const RegistryValue* named_default = tree.find_value(key, u"DEFAULT");
    WD_CHECK(default_value != nullptr);
    WD_CHECK(named_default != nullptr);
    WD_CHECK(default_value != named_default);
    if (default_value != nullptr && named_default != nullptr) {
        WD_CHECK_EQ(default_value->type, kRegDword);
        WD_CHECK_EQ(default_value->data.size(), std::size_t{4});
        WD_CHECK(named_default->type == kRegSz);
        WD_CHECK(named_default->data == utf16le(u"named", true));
    }
    WD_CHECK_EQ(tree.value_count(key), std::size_t{11});  // 9 cases + default + Default
}

WD_TEST(registry_tree_value_enumeration_is_sorted_and_stable) {
    RegistryKeyTree tree;
    const RegistryKeyId key = tree.create_path(u"\\Registry\\Machine\\EnumTest");
    WD_CHECK(key != kInvalidRegistryKey);

    // Insert out of order; the values must enumerate in UTF-16 code-unit order
    // (uppercase ASCII sorts before lowercase).
    struct Item {
        std::u16string_view name;
        std::byte marker;
    };
    const Item items[] = {
        {u"zeta", std::byte{1}},
        {u"Alpha", std::byte{2}},
        {u"beta", std::byte{3}},
        {u"Gamma", std::byte{4}},
        {u"Delta", std::byte{5}},
    };
    for (const Item& item : items) {
        WD_CHECK(tree.set_value(
            key, item.name,
            make_value(kRegDword, {item.marker, std::byte{0}, std::byte{0}, std::byte{0}})));
    }
    WD_CHECK_EQ(tree.value_count(key), std::size_t{5});

    const std::u16string_view expected[] = {u"Alpha", u"Delta", u"Gamma", u"beta", u"zeta"};
    const std::byte markers[] = {std::byte{2}, std::byte{5}, std::byte{4}, std::byte{3},
                                 std::byte{1}};
    for (std::size_t i = 0; i < 5; ++i) {
        std::u16string_view name;
        const RegistryValue* value = nullptr;
        WD_CHECK(tree.value_at(key, i, &name, &value));
        WD_CHECK(name == expected[i]);
        WD_CHECK(value != nullptr);
        if (value != nullptr) {
            WD_CHECK_EQ(value->type, kRegDword);
            WD_CHECK_EQ(value->data.size(), std::size_t{4});
            if (value->data.size() == 4) {
                WD_CHECK(value->data[0] == markers[i]);
            }
        }
    }

    // Out-of-range enumeration leaves outputs untouched.
    std::u16string_view sentinel_name = u"sentinel";
    const RegistryValue* sentinel_value = reinterpret_cast<const RegistryValue*>(1);
    WD_CHECK(!tree.value_at(key, 5, &sentinel_name, &sentinel_value));
    WD_CHECK(sentinel_name == u"sentinel");
    WD_CHECK(sentinel_value == reinterpret_cast<const RegistryValue*>(1));
    WD_CHECK(!tree.value_at(key, 99, &sentinel_name, &sentinel_value));
    WD_CHECK(!tree.value_at(key, 0, nullptr, &sentinel_value));
    WD_CHECK(!tree.value_at(key, 0, &sentinel_name, nullptr));

    // Deleting by a different casing removes the value; remaining order is stable.
    WD_CHECK(tree.delete_value(key, u"BETA"));
    WD_CHECK_EQ(tree.value_count(key), std::size_t{4});
    WD_CHECK(!tree.delete_value(key, u"BETA"));
    WD_CHECK(!tree.delete_value(key, u"missing"));
    WD_CHECK_EQ(tree.value_count(key), std::size_t{4});

    const std::u16string_view after_delete[] = {u"Alpha", u"Delta", u"Gamma", u"zeta"};
    for (std::size_t i = 0; i < 4; ++i) {
        std::u16string_view name;
        const RegistryValue* value = nullptr;
        WD_CHECK(tree.value_at(key, i, &name, &value));
        WD_CHECK(name == after_delete[i]);
    }

    // Re-inserting under a differently-cased name lands in sorted position.
    WD_CHECK(tree.set_value(
        key, u"Beta",
        make_value(kRegDword, {std::byte{9}, std::byte{0}, std::byte{0}, std::byte{0}})));
    WD_CHECK_EQ(tree.value_count(key), std::size_t{5});
    const std::u16string_view after_readd[] = {u"Alpha", u"Beta", u"Delta", u"Gamma",
                                               u"zeta"};
    for (std::size_t i = 0; i < 5; ++i) {
        std::u16string_view name;
        const RegistryValue* value = nullptr;
        WD_CHECK(tree.value_at(key, i, &name, &value));
        WD_CHECK(name == after_readd[i]);
    }
}

WD_TEST(registry_tree_volatile_flag_is_recorded) {
    RegistryKeyTree tree;
    const auto machine = tree.resolve_path(u"\\Registry\\Machine");
    WD_CHECK(machine.has_value());
    if (!machine.has_value()) {
        return;
    }

    bool created = false;
    const RegistryKeyId volatile_key =
        tree.create_key(*machine, u"VolKey", RegistryKeyFlags::volatile_key, &created);
    WD_CHECK(volatile_key != kInvalidRegistryKey);
    WD_CHECK(created);
    RegistryKeyInfo info;
    WD_CHECK(tree.key_info(volatile_key, &info));
    WD_CHECK(info.name == u"VolKey");
    WD_CHECK_EQ(info.flags, static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));

    created = true;
    const RegistryKeyId plain_key =
        tree.create_key(*machine, u"PlainKey", RegistryKeyFlags::none, &created);
    WD_CHECK(plain_key != kInvalidRegistryKey);
    WD_CHECK(created);
    WD_CHECK(tree.key_info(plain_key, &info));
    WD_CHECK(info.name == u"PlainKey");
    WD_CHECK_EQ(info.flags, 0u);

    // Re-creating an existing key keeps its original flag and reports created == false.
    created = true;
    const RegistryKeyId volatile_again =
        tree.create_key(*machine, u"volkey", RegistryKeyFlags::none, &created);
    WD_CHECK_EQ(volatile_again, volatile_key);
    WD_CHECK(!created);
    WD_CHECK(tree.key_info(volatile_key, &info));
    WD_CHECK_EQ(info.flags, static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));

    created = true;
    const RegistryKeyId plain_again =
        tree.create_key(*machine, u"PLAINKEY", RegistryKeyFlags::volatile_key, &created);
    WD_CHECK_EQ(plain_again, plain_key);
    WD_CHECK(!created);
    WD_CHECK(tree.key_info(plain_key, &info));
    WD_CHECK_EQ(info.flags, 0u);

    // create_path applies flags to newly created intermediates and leaves
    // existing keys untouched.
    const RegistryKeyId child = tree.create_path(u"\\Registry\\Machine\\VolPath\\Child",
                                                  RegistryKeyFlags::volatile_key);
    WD_CHECK(child != kInvalidRegistryKey);
    const auto vol_path = tree.resolve_path(u"\\Registry\\Machine\\VolPath");
    WD_CHECK(vol_path.has_value());
    if (vol_path.has_value()) {
        WD_CHECK(tree.key_info(*vol_path, &info));
        WD_CHECK(info.name == u"VolPath");
        WD_CHECK_EQ(info.flags, static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));
        WD_CHECK_EQ(info.subkey_count, std::size_t{1});
    }
    WD_CHECK(tree.key_info(child, &info));
    WD_CHECK(info.name == u"Child");
    WD_CHECK_EQ(info.flags, static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));

    const RegistryKeyId plain_sub = tree.create_path(
        u"\\Registry\\Machine\\PlainKey\\Sub", RegistryKeyFlags::volatile_key);
    WD_CHECK(plain_sub != kInvalidRegistryKey);
    WD_CHECK(tree.key_info(plain_key, &info));
    WD_CHECK_EQ(info.flags, 0u);  // pre-existing key keeps its flag
    WD_CHECK(tree.key_info(plain_sub, &info));
    WD_CHECK_EQ(info.flags, static_cast<std::uint32_t>(RegistryKeyFlags::volatile_key));
}
