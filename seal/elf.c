/* Minimal ELF parser implementation */
#include "elf.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <elf.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

static char *dupstr(const char *s) { if (!s) return NULL; return strdup(s); }

void seal_free_elf_info(struct seal_elf_info *info)
{
    if (!info) return;
    free(info->build_id);
    if (info->needed) {
        for (int i = 0; i < info->needed_count; ++i)
            free(info->needed[i]);
        free(info->needed);
    }
    free(info->interp);
}

/* Helper to read whole file into buffer. Returns NULL on error. */
static unsigned char *read_file(const char *path, size_t *sz)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) < 0) { close(fd); return NULL; }
    size_t len = st.st_size;
    unsigned char *buf = malloc(len);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0;
    while (off < len) {
        ssize_t r = read(fd, buf + off, len - off);
        if (r <= 0) { free(buf); close(fd); return NULL; }
        off += r;
    }
    close(fd);
    *sz = len;
    return buf;
}

static off_t vaddr_to_offset(Elf64_Phdr *ph, int phnum, Elf64_Addr vaddr)
{
    for (int i = 0; i < phnum; ++i) {
        Elf64_Phdr *p = &ph[i];
        if (p->p_type == PT_LOAD) {
            if (vaddr >= p->p_vaddr && vaddr < p->p_vaddr + p->p_memsz) {
                return (off_t)(p->p_offset + (vaddr - p->p_vaddr));
            }
        }
    }
    return -1;
}

int seal_parse_elf(const char *path, struct seal_elf_info *out)
{
    if (!out) return -1;
    memset(out, 0, sizeof(*out));
    size_t len; unsigned char *buf = read_file(path, &len);
    if (!buf) return -1;
    if (len < EI_NIDENT) { free(buf); return -1; }
    if (buf[EI_MAG0] != ELFMAG0 || buf[EI_MAG1] != ELFMAG1 || buf[EI_MAG2] != ELFMAG2 || buf[EI_MAG3] != ELFMAG3) { free(buf); return -1; }
    int cls = buf[EI_CLASS];
    if (cls == ELFCLASS64) {
        if (len < sizeof(Elf64_Ehdr)) { free(buf); return -1; }
        Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
        Elf64_Phdr *ph = (Elf64_Phdr *)(buf + eh->e_phoff);
        int phnum = eh->e_phnum;

        /* Find PT_DYNAMIC and PT_NOTE and PT_INTERP. */
        Elf64_Addr dyn_vaddr = 0; Elf64_Xword dyn_size = 0;
        Elf64_Addr note_vaddr = 0; Elf64_Xword note_size = 0;
        Elf64_Addr interp_vaddr = 0; Elf64_Xword interp_size = 0;
        for (int i = 0; i < phnum; ++i) {
            if (ph[i].p_type == PT_DYNAMIC) { dyn_vaddr = ph[i].p_vaddr; dyn_size = ph[i].p_memsz; }
            else if (ph[i].p_type == PT_NOTE) { note_vaddr = ph[i].p_vaddr; note_size = ph[i].p_memsz; }
            else if (ph[i].p_type == PT_INTERP) { interp_vaddr = ph[i].p_vaddr; interp_size = ph[i].p_memsz; }
        }

        /* Parse PT_INTERP if present */
        if (interp_vaddr) {
            off_t off = vaddr_to_offset(ph, phnum, interp_vaddr);
            if (off >= 0 && (size_t)off < len) {
                char *s = (char *)(buf + off);
                out->interp = strdup(s);
            }
        }

        /* Parse notes for GNU build-id */
        if (note_vaddr) {
            off_t off = vaddr_to_offset(ph, phnum, note_vaddr);
            if (off >= 0 && (size_t)off < len) {
                size_t pos = off;
                while (pos + sizeof(Elf64_Nhdr) < len) {
                    Elf64_Nhdr *nh = (Elf64_Nhdr *)(buf + pos);
                    pos += sizeof(Elf64_Nhdr);
                    uint32_t namesz = nh->n_namesz;
                    uint32_t descsz = nh->n_descsz;
                    uint32_t type = nh->n_type;
                    if (pos + namesz > len) break;
                    char *name = (char *)(buf + pos);
                    pos += ((namesz + 3) & ~3);
                    if (pos + descsz > len) break;
                    unsigned char *desc = buf + pos;
                    if (namesz >= 4 && strncmp(name, "GNU", 3) == 0 && type == NT_GNU_BUILD_ID) {
                        /* build-id found */
                        char *hex = malloc(descsz*2 + 1);
                        for (uint32_t i = 0; i < descsz; ++i) {
                            static const char hexchars[] = "0123456789abcdef";
                            hex[i*2] = hexchars[(desc[i] >> 4) & 0xF];
                            hex[i*2+1] = hexchars[desc[i] & 0xF];
                        }
                        hex[descsz*2] = '\0';
                        out->build_id = hex;
                        break;
                    }
                    pos += ((descsz + 3) & ~3);
                }
            }
        }

        /* Parse dynamic section for DT_NEEDED and DT_STRTAB */
        if (dyn_vaddr) {
            off_t off = vaddr_to_offset(ph, phnum, dyn_vaddr);
            if (off >= 0 && (size_t)off < len) {
                Elf64_Dyn *dyn = (Elf64_Dyn *)(buf + off);
                /* Need to find DT_STRTAB address */
                Elf64_Addr strtab_v = 0; size_t strtab_sz = 0;
                for (size_t idx = 0; ; ++idx) {
                    Elf64_Dyn *d = &dyn[idx];
                    if (d->d_tag == DT_NULL) break;
                    if (d->d_tag == DT_STRTAB) strtab_v = d->d_un.d_ptr;
                    if (d->d_tag == DT_STRSZ) strtab_sz = d->d_un.d_val;
                }
                if (strtab_v) {
                    off_t str_off = vaddr_to_offset(ph, phnum, strtab_v);
                    if (str_off >= 0 && (size_t)str_off < len) {
                        char *strtab = (char *)(buf + str_off);
                        /* Collect DT_NEEDED entries */
                        int needcap = 8; int needcnt = 0;
                        char **needed = malloc(sizeof(char*) * needcap);
                        for (size_t idx = 0; ; ++idx) {
                            Elf64_Dyn *d = &dyn[idx];
                            if (d->d_tag == DT_NULL) break;
                            if (d->d_tag == DT_NEEDED) {
                                const char *s = strtab + d->d_un.d_val;
                                if (needcnt == needcap) {
                                    needcap *= 2; needed = realloc(needed, sizeof(char*) * needcap);
                                }
                                needed[needcnt++] = strdup(s);
                            }
                        }
                        if (needcnt) {
                            out->needed = needed;
                            out->needed_count = needcnt;
                        } else {
                            free(needed);
                        }
                    }
                }
            }
        }

    } else if (cls == ELFCLASS32) {
        if (len < sizeof(Elf32_Ehdr)) { free(buf); return -1; }
        Elf32_Ehdr *eh = (Elf32_Ehdr *)buf;
        Elf32_Phdr *ph = (Elf32_Phdr *)(buf + eh->e_phoff);
        int phnum = eh->e_phnum;

        Elf32_Addr dyn_vaddr = 0; Elf32_Word dyn_size = 0;
        Elf32_Addr note_vaddr = 0; Elf32_Word note_size = 0;
        Elf32_Addr interp_vaddr = 0; Elf32_Word interp_size = 0;
        for (int i = 0; i < phnum; ++i) {
            if (ph[i].p_type == PT_DYNAMIC) { dyn_vaddr = ph[i].p_vaddr; dyn_size = ph[i].p_memsz; }
            else if (ph[i].p_type == PT_NOTE) { note_vaddr = ph[i].p_vaddr; note_size = ph[i].p_memsz; }
            else if (ph[i].p_type == PT_INTERP) { interp_vaddr = ph[i].p_vaddr; interp_size = ph[i].p_memsz; }
        }
        if (interp_vaddr) {
            off_t off = -1;
            for (int i = 0; i < phnum; ++i) {
                if (ph[i].p_type == PT_LOAD) {
                    if (interp_vaddr >= ph[i].p_vaddr && interp_vaddr < ph[i].p_vaddr + ph[i].p_memsz) {
                        off = ph[i].p_offset + (interp_vaddr - ph[i].p_vaddr);
                        break;
                    }
                }
            }
            if (off >= 0 && (size_t)off < len) out->interp = strdup((char *)(buf + off));
        }
        /* Notes and dynamic parsing omitted for 32-bit for brevity */
    }

    free(buf);
    return 0;
}
