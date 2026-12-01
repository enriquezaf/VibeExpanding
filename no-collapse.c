/*
 * no-collapse — LD_PRELOAD hook that forces vibe-rs to render thinking and
 * tool-call groups always expanded. The binary on disk is never modified;
 * every patch site is located at runtime from the running binary.
 *
 * Patches:
 * 1. <app::View as Default>::default: tools_collapsed starts false, un-gating
 *    the seeding paths. Located via symbol suffix, then the movabs packing
 *    the eight default bools; its tools_collapsed byte is cleared.
 * 2. expand_live_foldable: the branch skipping non-reasoning rows is NOPed,
 *    so every live entry id is seeded.
 * 3. Every (pointer, length) pair in writable data whose target starts with
 *    "tool-group:" has its length zeroed, so group keys equal the bare first
 *    entry id — already seeded by patch 2 when the entry streamed in.
 *    Ctrl+O, mouse clicks and resume keep working (no prefix parsing exists).
 */

#define _GNU_SOURCE
#include <elf.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* movabs $0x1010100000100,%rax — the eight default bools of app::View packed
 * in declaration order; byte 3, tools_collapsed, is the patch target. */
static const uint8_t VIEW_DEFAULT_BOOL_STORE[] = {
    0x48, 0xb8, 0x00, 0x01, 0x00, 0x00, 0x01, 0x01, 0x01, 0x00};
static const uint8_t VIEW_DEFAULT_TOOLS_COLLAPSED_FALSE[] = {0x00};

/* test %al,%al; je <skip seeding> — the is_reasoning gate. The je displacement
 * varies per build, so only the opcode is matched and both bytes are NOPed. */
static const uint8_t REASONING_ONLY_BRANCH[] = {0x84, 0xc0, 0x74};
static const uint8_t REASONING_ONLY_BRANCH_NOPS[] = {0x90, 0x90};

/* written over the length half of a patched pair: an empty string */
static const uint8_t EMPTY_STRING_LENGTH[] = {0, 0, 0, 0, 0, 0, 0, 0};

static const char GROUP_KEY_PREFIX[] = "tool-group:";
static const size_t GROUP_KEY_PREFIX_LENGTH = sizeof(GROUP_KEY_PREFIX) - 1;

static const char VIBE_RS_NAME[] = "vibe-rs";
static const size_t VIBE_RS_NAME_LENGTH = sizeof(VIBE_RS_NAME) - 1;

struct img_segment {
    uint32_t type;
    uint32_t flags;
    uint64_t vaddr;
    uint64_t memsz;
};

struct required_symbol {
    const char *mangled_suffix;
    const char *mangled_contains;
    uint64_t vaddr;
    uint64_t size;
    int match_count;
};

static struct required_symbol required_symbols[] = {
    /* <vibe_rs::app::View as core::default::Default>::default */
    {.mangled_suffix = "7default7Default7default", .mangled_contains = "4View"},
    /* event_handler::expand_live_foldable */
    {.mangled_suffix = "20expand_live_foldable", .mangled_contains = NULL},
};

enum {
    VIEW_DEFAULT_SYMBOL,
    EXPAND_LIVE_FOLDABLE_SYMBOL,
};

/* one code patch: find pattern once inside the symbol's bytes, then write
 * replacement at pattern + offset_in_pattern */
struct patch_site {
    const struct required_symbol *symbol;
    const char *symbol_description;
    const uint8_t *pattern;
    size_t pattern_length;
    size_t offset_in_pattern;
    const uint8_t *replacement;
    size_t replacement_length;
    const char *pattern_failure_reason;
};

static const struct patch_site patch_sites[] = {
    {
        .symbol = &required_symbols[VIEW_DEFAULT_SYMBOL],
        .symbol_description = "<app::View as Default>::default",
        .pattern = VIEW_DEFAULT_BOOL_STORE,
        .pattern_length = sizeof(VIEW_DEFAULT_BOOL_STORE),
        .offset_in_pattern = 3,
        .replacement = VIEW_DEFAULT_TOOLS_COLLAPSED_FALSE,
        .replacement_length = sizeof(VIEW_DEFAULT_TOOLS_COLLAPSED_FALSE),
        .pattern_failure_reason =
            "tools_collapsed store not found in View::default (bool packing changed?)",
    },
    {
        .symbol = &required_symbols[EXPAND_LIVE_FOLDABLE_SYMBOL],
        .symbol_description = "expand_live_foldable",
        .pattern = REASONING_ONLY_BRANCH,
        .pattern_length = sizeof(REASONING_ONLY_BRANCH),
        .offset_in_pattern = 2,
        .replacement = REASONING_ONLY_BRANCH_NOPS,
        .replacement_length = sizeof(REASONING_ONLY_BRANCH_NOPS),
        .pattern_failure_reason =
            "is_reasoning branch not found in expand_live_foldable (codegen changed?)",
    },
};

static uintptr_t img_base;
static struct img_segment img_segments[32];
static int img_segment_count;
static uintptr_t relro_start;
static uintptr_t relro_end;

/* The loaded segment fully containing [address, address + length), or NULL.
 * Every memory access in this file is validated through this first. */
static const struct img_segment *segment_containing(const void *address, size_t length)
{
    uintptr_t start = (uintptr_t)address;
    for (int segment_index = 0; segment_index < img_segment_count; segment_index++) {
        const struct img_segment *segment = &img_segments[segment_index];
        if (segment->type != PT_LOAD)
            continue;
        uintptr_t segment_start = img_base + segment->vaddr;
        if (start < segment_start)
            continue;
        uintptr_t offset_in_segment = start - segment_start;
        if (offset_in_segment > segment->memsz ||
            length > segment->memsz - offset_in_segment)
            continue;
        return segment;
    }
    return NULL;
}

/* Write replacement_length bytes at target, briefly making the page writable.
 * Refuses targets outside the loaded segments; the page is restored to the
 * protection its own segment calls for. */
static int write_protected(uint8_t *target, const uint8_t *replacement,
                           size_t replacement_length)
{
    const struct img_segment *segment = segment_containing(target, replacement_length);
    if (segment == NULL)
        return 0;
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        return 0;
    uintptr_t page_start = (uintptr_t)target & ~((uintptr_t)page_size - 1);
    size_t page_span = ((uintptr_t)target + replacement_length) - page_start;
    if (mprotect((void *)page_start, page_span, PROT_READ | PROT_WRITE | PROT_EXEC) != 0)
        return 0;
    memcpy(target, replacement, replacement_length);
    int restored_protection;
    if (segment->flags & PF_X)
        restored_protection = PROT_READ | PROT_EXEC;
    else if (page_start >= relro_start && page_start < relro_end)
        restored_protection = PROT_READ;
    else
        restored_protection = PROT_READ | PROT_WRITE;
    mprotect((void *)page_start, page_span, restored_protection);
    return 1;
}

/* Apply one patch site. Its symbol must match exactly one function and its
 * pattern exactly once inside that function. Prints a diagnostic and returns
 * 0 on any failure. */
static int apply_patch_site(const struct patch_site *site)
{
    if (site->symbol->match_count != 1) {
        fprintf(stderr, "no-collapse: %s not found uniquely (%d matches)\n",
                site->symbol_description, site->symbol->match_count);
        return 0;
    }
    const uint8_t *symbol_start = (const uint8_t *)(img_base + site->symbol->vaddr);
    if (site->symbol->size < site->pattern_length ||
        segment_containing(symbol_start, site->symbol->size) == NULL) {
        fprintf(stderr, "no-collapse: %s\n", site->pattern_failure_reason);
        return 0;
    }
    int match_count = 0;
    size_t match_offset = 0;
    for (size_t scan_offset = 0; scan_offset + site->pattern_length <= site->symbol->size;
         scan_offset++) {
        if (memcmp(symbol_start + scan_offset, site->pattern, site->pattern_length) != 0)
            continue;
        match_count++;
        match_offset = scan_offset;
    }
    int patch_applied =
        match_count == 1 &&
        match_offset + site->offset_in_pattern + site->replacement_length <=
            site->symbol->size &&
        write_protected((uint8_t *)(symbol_start + match_offset + site->offset_in_pattern),
                        site->replacement, site->replacement_length);
    if (!patch_applied)
        fprintf(stderr, "no-collapse: %s\n", site->pattern_failure_reason);
    return patch_applied;
}

/* Zero the length half of every (pointer, length) pair in writable data whose
 * target starts with GROUP_KEY_PREFIX. Returns the number of pairs patched. */
static int patch_group_key_prefixes(void)
{
    int patched_count = 0;
    for (int segment_index = 0; segment_index < img_segment_count; segment_index++) {
        const struct img_segment *segment = &img_segments[segment_index];
        if (segment->type != PT_LOAD || !(segment->flags & PF_W))
            continue;
        uint8_t *segment_start = (uint8_t *)(img_base + segment->vaddr);
        for (uint64_t pair_offset = 0; pair_offset + 16 <= segment->memsz; pair_offset += 8) {
            uint64_t key_address;
            memcpy(&key_address, segment_start + pair_offset, sizeof(key_address));
            if (segment_containing((const void *)(uintptr_t)key_address,
                                   GROUP_KEY_PREFIX_LENGTH) == NULL)
                continue;
            if (memcmp((const void *)(uintptr_t)key_address, GROUP_KEY_PREFIX,
                       GROUP_KEY_PREFIX_LENGTH) != 0)
                continue;
            if (write_protected(segment_start + pair_offset + sizeof(key_address),
                                EMPTY_STRING_LENGTH, sizeof(EMPTY_STRING_LENGTH)))
                patched_count++;
        }
    }
    return patched_count;
}

/* The python launcher preloads this library too; only vibe-rs is patched. */
static int exe_is_vibe_rs(void)
{
    const char *exe_path = (const char *)getauxval(AT_EXECFN);
    if (exe_path == NULL)
        return 0;
    const char *exe_name = strrchr(exe_path, '/');
    exe_name = exe_name != NULL ? exe_name + 1 : exe_path;
    return strlen(exe_name) == VIBE_RS_NAME_LENGTH &&
           memcmp(exe_name, VIBE_RS_NAME, VIBE_RS_NAME_LENGTH) == 0;
}

/* Copy the program headers out of the mapped executable, derive the load bias
 * from AT_PHDR, and record the GNU_RELRO range. Returns 0 on malformed input. */
static int load_img_segments(const Elf64_Ehdr *elf_header, size_t mapped_size)
{
    if (elf_header->e_phentsize < sizeof(Elf64_Phdr) ||
        elf_header->e_phentsize > mapped_size ||
        elf_header->e_phnum > sizeof(img_segments) / sizeof(img_segments[0]))
        return 0;
    if (elf_header->e_phoff > mapped_size ||
        (uint64_t)elf_header->e_phnum * elf_header->e_phentsize >
            mapped_size - elf_header->e_phoff)
        return 0;
    uintptr_t phdr_runtime_address = (uintptr_t)getauxval(AT_PHDR);
    if (phdr_runtime_address == 0)
        return 0;

    const Elf64_Phdr *program_headers =
        (const Elf64_Phdr *)((const uint8_t *)elf_header + elf_header->e_phoff);
    int phdr_segment_found = 0;
    uint64_t relro_vaddr = 0;
    uint64_t relro_memsz = 0;
    for (int header_index = 0; header_index < elf_header->e_phnum; header_index++) {
        img_segments[header_index].type = program_headers[header_index].p_type;
        img_segments[header_index].flags = program_headers[header_index].p_flags;
        img_segments[header_index].vaddr = program_headers[header_index].p_vaddr;
        img_segments[header_index].memsz = program_headers[header_index].p_memsz;
        if (program_headers[header_index].p_type == PT_PHDR) {
            img_base = phdr_runtime_address - program_headers[header_index].p_vaddr;
            phdr_segment_found = 1;
        }
        if (program_headers[header_index].p_type == PT_GNU_RELRO) {
            relro_vaddr = program_headers[header_index].p_vaddr;
            relro_memsz = program_headers[header_index].p_memsz;
        }
    }
    if (!phdr_segment_found)
        return 0;
    img_segment_count = elf_header->e_phnum;
    relro_start = img_base + relro_vaddr;
    relro_end = relro_start + relro_memsz;
    return 1;
}

/* Fill required_symbols from the executable's symtab. A symbol matches when
 * its mangled name ends with mangled_suffix and contains mangled_contains;
 * more than one match is left for the caller to reject. */
static void find_required_symbols(const Elf64_Ehdr *elf_header, size_t mapped_size)
{
    const uint8_t *mapped_bytes = (const uint8_t *)elf_header;
    if (elf_header->e_shentsize < sizeof(Elf64_Shdr) ||
        elf_header->e_shentsize > mapped_size ||
        elf_header->e_shoff == 0 || elf_header->e_shoff > mapped_size ||
        elf_header->e_shnum == 0 ||
        (uint64_t)elf_header->e_shnum * elf_header->e_shentsize >
            mapped_size - elf_header->e_shoff)
        return;

    const Elf64_Shdr *section_headers =
        (const Elf64_Shdr *)(mapped_bytes + elf_header->e_shoff);
    const Elf64_Shdr *symtab = NULL;
    for (uint16_t section_index = 0; section_index < elf_header->e_shnum; section_index++) {
        if (section_headers[section_index].sh_type == SHT_SYMTAB) {
            symtab = &section_headers[section_index];
            break;
        }
    }
    if (symtab == NULL || symtab->sh_link >= elf_header->e_shnum)
        return;
    const Elf64_Shdr *strtab = &section_headers[symtab->sh_link];
    if (strtab->sh_type != SHT_STRTAB || strtab->sh_offset > mapped_size ||
        strtab->sh_size > mapped_size - strtab->sh_offset ||
        symtab->sh_offset > mapped_size ||
        symtab->sh_size > mapped_size - symtab->sh_offset ||
        symtab->sh_entsize < sizeof(Elf64_Sym))
        return;

    size_t symbol_count = symtab->sh_size / symtab->sh_entsize;
    const char *strtab_start = (const char *)(mapped_bytes + strtab->sh_offset);
    const char *strtab_end = strtab_start + strtab->sh_size;

    for (size_t symbol_index = 0; symbol_index < symbol_count; symbol_index++) {
        const Elf64_Sym *elf_symbol =
            (const Elf64_Sym *)(mapped_bytes + symtab->sh_offset +
                                symbol_index * symtab->sh_entsize);
        if (ELF64_ST_TYPE(elf_symbol->st_info) != STT_FUNC || elf_symbol->st_value == 0)
            continue;
        if (elf_symbol->st_name >= strtab->sh_size)
            continue;
        const char *symbol_name = strtab_start + elf_symbol->st_name;
        size_t symbol_name_length = 0;
        while (symbol_name + symbol_name_length < strtab_end &&
               symbol_name[symbol_name_length] != '\0')
            symbol_name_length++;
        if (symbol_name + symbol_name_length == strtab_end)
            continue;

        for (size_t required_index = 0;
             required_index < sizeof(required_symbols) / sizeof(required_symbols[0]);
             required_index++) {
            struct required_symbol *required = &required_symbols[required_index];
            size_t suffix_length = strlen(required->mangled_suffix);
            if (symbol_name_length < suffix_length ||
                memcmp(symbol_name + symbol_name_length - suffix_length,
                       required->mangled_suffix, suffix_length) != 0)
                continue;
            if (required->mangled_contains != NULL &&
                strstr(symbol_name, required->mangled_contains) == NULL)
                continue;
            required->match_count++;
            required->vaddr = elf_symbol->st_value;
            required->size = elf_symbol->st_size;
        }
    }
}

__attribute__((constructor))
static void no_collapse_init(void)
{
    if (!exe_is_vibe_rs())
        return;

    int executable_fd = open("/proc/self/exe", O_RDONLY);
    if (executable_fd < 0) {
        fprintf(stderr, "no-collapse: cannot open /proc/self/exe\n");
        abort();
    }
    struct stat executable_status;
    if (fstat(executable_fd, &executable_status) != 0 ||
        executable_status.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "no-collapse: /proc/self/exe is not a readable ELF file\n");
        abort();
    }
    size_t executable_size = (size_t)executable_status.st_size;
    void *mapped_executable =
        mmap(NULL, executable_size, PROT_READ, MAP_PRIVATE, executable_fd, 0);
    close(executable_fd);
    if (mapped_executable == MAP_FAILED) {
        fprintf(stderr, "no-collapse: cannot map /proc/self/exe\n");
        abort();
    }
    const Elf64_Ehdr *elf_header = mapped_executable;
    if (memcmp(elf_header->e_ident, ELFMAG, SELFMAG) != 0 ||
        elf_header->e_ident[EI_CLASS] != ELFCLASS64 ||
        elf_header->e_machine != EM_X86_64) {
        fprintf(stderr, "no-collapse: /proc/self/exe is not a 64-bit x86 ELF\n");
        abort();
    }
    if (!load_img_segments(elf_header, executable_size)) {
        fprintf(stderr, "no-collapse: program headers missing or malformed\n");
        abort();
    }
    find_required_symbols(elf_header, executable_size);
    munmap(mapped_executable, executable_size);

    int failure_count = 0;
    for (size_t site_index = 0;
         site_index < sizeof(patch_sites) / sizeof(patch_sites[0]); site_index++) {
        if (!apply_patch_site(&patch_sites[site_index]))
            failure_count++;
    }

    if (patch_group_key_prefixes() < 1) {
        fprintf(stderr, "no-collapse: no \"%s\" pair found in writable data\n",
                GROUP_KEY_PREFIX);
        failure_count++;
    }

    if (failure_count > 0) {
        fprintf(stderr, "no-collapse: %d site(s) failed; aborting rather than "
                        "running unpatched\n", failure_count);
        abort();
    }
}
