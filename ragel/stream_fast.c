#include "stream_fast.h"
#include <stdlib.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define RAGEL_NOINLINE __attribute__((noinline))
#define RAGEL_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define RAGEL_LIKELY(x)   __builtin_expect(!!(x), 1)
#else
#define RAGEL_NOINLINE
#define RAGEL_UNLIKELY(x) (x)
#define RAGEL_LIKELY(x)   (x)
#endif

static const uint8_t ragel_utf8_class[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3, 11, 6, 6, 6, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
};

static const uint8_t ragel_utf8_trans[108] = {
    0, 12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72,
    12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 0, 12, 12, 12, 12, 12, 0, 12, 0, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12,
    12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
};

static double ragel_win24_log2_24 = 4.58496250072115608138;
static double ragel_win24_clog2c[25] = {
    0.0,
    0.0,
    2.0,
    4.75488750216346824414,
    8.0,
    11.60964047443681173935,
    15.50977500432693648828,
    19.65148445440322814149,
    24.0,
    28.52932501298080946485,
    33.21928094887362347870,
    38.05374780501027591383,
    43.01955000865387297656,
    48.10571633583419081457,
    53.30296890880645628298,
    58.60335893412777220780,
    64.0,
    69.48686830125576994382,
    75.05865002596161892970,
    80.71062297719933571476,
    86.43856189774724695741,
    92.23868587219147021048,
    98.10749561002055182766,
    104.04193632037705279479,
    110.03910001730774595312,
};

void ragel_c_set_win24_lut(double log2_24, const double *clog2c25) {
    ragel_win24_log2_24 = log2_24;
    if (clog2c25 != NULL) {
        memcpy(ragel_win24_clog2c, clog2c25, 25 * sizeof(double));
    }
}

static uint8_t ragel_tables_ready = 0;
static uint8_t ragel_lower_lut[256];
static uint8_t ragel_trim_ws_lut[256];
static uint8_t ragel_morph_lut[256];
static uint8_t ragel_b64_body_lut[256];
static uint8_t ragel_escape_cand_lut[256];
static uint8_t ragel_hex_lut[256];
static uint8_t ragel_alpha_lut[256];
static uint8_t ragel_word_lut[256];

int ragel_c_init_tables(int dummy) {
    (void)dummy;
    if (ragel_tables_ready) {
        return 0;
    }
    for (int i = 0; i < 256; i++) {
        uint8_t b = (uint8_t)i;
        ragel_lower_lut[i] = (b >= 'A' && b <= 'Z') ? (uint8_t)(b + ('a' - 'A')) : b;
        ragel_trim_ws_lut[i] = (b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f') ? 1 : 0;
        ragel_morph_lut[i] = 0;
        if (b >= 'a' && b <= 'z') {
            ragel_morph_lut[i] = 1;
            ragel_alpha_lut[i] = 1;
            ragel_word_lut[i] = 1;
        } else if (b >= 'A' && b <= 'Z') {
            ragel_morph_lut[i] = 2;
            ragel_alpha_lut[i] = 1;
            ragel_word_lut[i] = 1;
        } else if (b >= '0' && b <= '9') {
            ragel_word_lut[i] = 1;
        } else if (b == '_') {
            ragel_word_lut[i] = 1;
        }
        if ((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
            ragel_hex_lut[i] = 1;
        }
        if ((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
            b == '+' || b == '/' || b == '-' || b == '_') {
            ragel_b64_body_lut[i] = 1;
        }
        switch (b) {
            case 0: case '%': case '\\': case '&': case '/': case '$': case '<':
            case 0xc0: case 0xc1: case 0xc4: case 0xe0: case 0xe2: case 0xe5: case 0xef: case 0xf0:
            case '0': case '\'': case '"':
                ragel_escape_cand_lut[i] = 1;
                break;
            default:
                ragel_escape_cand_lut[i] = 0;
                break;
        }
    }
    ragel_morph_lut['('] = 3;
    ragel_morph_lut[')'] = 4;
    ragel_morph_lut['['] = 5;
    ragel_morph_lut[']'] = 6;
    ragel_morph_lut['{'] = 7;
    ragel_morph_lut['}'] = 8;
    ragel_morph_lut['\''] = 9;
    ragel_morph_lut['"'] = 9;
    ragel_morph_lut['`'] = 9;
    ragel_tables_ready = 1;
    return 0;
}

static void *ragel_dup_buf(const void *src, size_t nbytes) {
    if (nbytes == 0 || src == NULL) return NULL;
    void *dst = malloc(nbytes);
    if (!dst) return NULL;
    memcpy(dst, src, nbytes);
    return dst;
}

ragel_c_prog *ragel_c_prog_alloc(void) {
    return (ragel_c_prog *)calloc(1, sizeof(ragel_c_prog));
}

static void ragel_free_trie(ragel_c_trie *t) {
    free(t->trans);
    free(t->out_start);
    free(t->out_end);
    free(t->out_flat);
}

void ragel_c_prog_free(ragel_c_prog *p) {
    if (!p) return;
    free(p->ac_trans16);
    free(p->ac_trans32);
    free(p->ac_out_start);
    free(p->ac_out_end);
    free(p->ac_state_pure);
    free(p->ac_out_flat);
    free(p->pure_binds);
    free(p->guards);
    free(p->flag_pool);
    free(p->slot_pool);
    free(p->mask_pool);
    free(p->raw_bytes_pool);
    free(p->chains);
    free(p->entry_pool);
    free(p->adv_pool);
    free(p->starter_flat);
    if (p->glushkovs) {
        for (uint32_t i = 0; i < p->glushkovs_len; i++) {
            free(p->glushkovs[i].reach_flat);
            free(p->glushkovs[i].exc_flw);
        }
        free(p->glushkovs);
    }
    ragel_free_trie(&p->raw_soi);
    ragel_free_trie(&p->trim_soi);
    ragel_free_trie(&p->sol_strict);
    ragel_free_trie(&p->sol_indent);
    for (int i = 0; i < p->num_prods && i < RAGEL_MAX_PRODS; i++) {
        free(p->prods[i].trans);
        free(p->prods[i].eff_table);
        free(p->prods[i].effects);
    }
    free(p);
}

int ragel_c_prog_set_ac16(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint16_t *trans, uint32_t trans_len) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    uint16_t *cp = (uint16_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint16_t));
    if (!cp) return -1;
    p->ac_use32 = 0;
    p->ac_alpha_shift = shift;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans16 = cp;
    return 0;
}

int ragel_c_prog_set_ac32(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint32_t *trans, uint32_t trans_len) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    uint32_t *cp = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!cp) return -1;
    p->ac_use32 = 1;
    p->ac_alpha_shift = shift;
    memcpy(p->ac_alpha_map, alpha_map, 256);
    p->ac_trans32 = cp;
    return 0;
}

int ragel_c_prog_set_ac_outputs(
    ragel_c_prog *p,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_ac_out *out_flat, uint32_t out_flat_len,
    const ragel_c_pure_bind *binds, uint32_t binds_len,
    const ragel_c_guard *guards, uint32_t guards_len,
    const uint16_t *flags, uint32_t flags_len,
    const ragel_c_slot_delta *slots, uint32_t slots_len,
    const uint64_t *masks, uint32_t masks_len,
    const uint8_t *raw_bytes, uint32_t raw_bytes_len
) {
    if (!p) return -1;
    if (num_states > 0) {
        p->ac_out_start = (uint32_t *)ragel_dup_buf(out_start, (size_t)num_states * sizeof(uint32_t));
        p->ac_out_end = (uint32_t *)ragel_dup_buf(out_end, (size_t)num_states * sizeof(uint32_t));
        p->ac_state_pure = (uint8_t *)calloc((size_t)num_states, 1);
        if (!p->ac_out_start || !p->ac_out_end || !p->ac_state_pure) return -1;
        p->ac_num_states = num_states;
    }
    if (out_flat_len > 0) {
        p->ac_out_flat = (ragel_c_ac_out *)ragel_dup_buf(out_flat, (size_t)out_flat_len * sizeof(ragel_c_ac_out));
        if (!p->ac_out_flat) return -1;
        p->ac_out_flat_len = out_flat_len;
    }
    for (uint32_t s = 0; s < num_states; s++) {
        uint32_t os = out_start[s];
        uint32_t oe = out_end[s];
        if (os < oe) {
            uint8_t pure = 1;
            for (uint32_t oi = os; oi < oe; oi++) {
                uint8_t k = out_flat[oi].kind;
                if (k != RAGEL_AC_PURE_LEAF && k != RAGEL_AC_TRIM_SUFFIX) {
                    pure = 0;
                    break;
                }
            }
            p->ac_state_pure[s] = pure;
        }
    }
    if (binds_len > 0) {
        p->pure_binds = (ragel_c_pure_bind *)ragel_dup_buf(binds, (size_t)binds_len * sizeof(ragel_c_pure_bind));
        if (!p->pure_binds) return -1;
        p->pure_binds_len = binds_len;
    }
    if (guards_len > 0) {
        p->guards = (ragel_c_guard *)ragel_dup_buf(guards, (size_t)guards_len * sizeof(ragel_c_guard));
        if (!p->guards) return -1;
        p->guards_len = guards_len;
    }
    if (flags_len > 0) {
        p->flag_pool = (uint16_t *)ragel_dup_buf(flags, (size_t)flags_len * sizeof(uint16_t));
        if (!p->flag_pool) return -1;
        p->flag_pool_len = flags_len;
    }
    if (slots_len > 0) {
        p->slot_pool = (ragel_c_slot_delta *)ragel_dup_buf(slots, (size_t)slots_len * sizeof(ragel_c_slot_delta));
        if (!p->slot_pool) return -1;
        p->slot_pool_len = slots_len;
    }
    if (masks_len > 0) {
        p->mask_pool = (uint64_t *)ragel_dup_buf(masks, (size_t)masks_len * sizeof(uint64_t));
        if (!p->mask_pool) return -1;
        p->mask_pool_len = masks_len;
    }
    if (raw_bytes_len > 0) {
        p->raw_bytes_pool = (uint8_t *)ragel_dup_buf(raw_bytes, (size_t)raw_bytes_len);
        if (!p->raw_bytes_pool) return -1;
        p->raw_bytes_pool_len = raw_bytes_len;
    }
    return 0;
}

int ragel_c_prog_set_chains(
    ragel_c_prog *p,
    const ragel_c_chain_meta *chains, uint32_t num_chains,
    const uint16_t *entries, uint32_t entries_len,
    const ragel_c_advance_edge *advs, uint32_t advs_len
) {
    if (!p) return -1;
    if (num_chains > 0) {
        p->chains = (ragel_c_chain_meta *)ragel_dup_buf(chains, (size_t)num_chains * sizeof(ragel_c_chain_meta));
        if (!p->chains) return -1;
        p->num_chains = num_chains;
    }
    if (entries_len > 0) {
        p->entry_pool = (uint16_t *)ragel_dup_buf(entries, (size_t)entries_len * sizeof(uint16_t));
        if (!p->entry_pool) return -1;
        p->entry_pool_len = entries_len;
    }
    if (advs_len > 0) {
        p->adv_pool = (ragel_c_advance_edge *)ragel_dup_buf(advs, (size_t)advs_len * sizeof(ragel_c_advance_edge));
        if (!p->adv_pool) return -1;
        p->adv_pool_len = advs_len;
    }
    return 0;
}

void ragel_c_prog_set_starters(ragel_c_prog *p, const uint64_t *mask4, const uint64_t *accept1_4, const uint64_t *union_next_1024) {
    if (!p) return;
    memcpy(p->starter_mask, mask4, 4 * sizeof(uint64_t));
    memcpy(p->starter_accept1_mask, accept1_4, 4 * sizeof(uint64_t));
    memcpy(p->starter_union_next, union_next_1024, 256 * 4 * sizeof(uint64_t));
}

int ragel_c_prog_set_starter_nfas(
    ragel_c_prog *p,
    const uint32_t *starter_start256, const uint32_t *starter_end256,
    const ragel_c_starter *starter_flat, uint32_t starter_flat_len,
    uint32_t num_glushkovs
) {
    if (!p) return -1;
    memcpy(p->starter_start, starter_start256, 256 * sizeof(uint32_t));
    memcpy(p->starter_end, starter_end256, 256 * sizeof(uint32_t));
    if (starter_flat_len > 0) {
        p->starter_flat = (ragel_c_starter *)ragel_dup_buf(starter_flat, (size_t)starter_flat_len * sizeof(ragel_c_starter));
        if (!p->starter_flat) return -1;
        p->starter_flat_len = starter_flat_len;
    }
    if (num_glushkovs > 0) {
        p->glushkovs = (ragel_c_glushkov *)calloc((size_t)num_glushkovs, sizeof(ragel_c_glushkov));
        if (!p->glushkovs) return -1;
        p->glushkovs_len = num_glushkovs;
    }
    return 0;
}

int ragel_c_prog_set_glushkov(
    ragel_c_prog *p, uint32_t g_idx, uint8_t nword, uint8_t has_zw,
    const uint64_t *chain_tgt8, const uint64_t *exc_mask8, const uint64_t *last_any8,
    const uint64_t *reach_flat, uint32_t reach_len,
    const uint64_t *exc_flw, uint32_t exc_flw_rows
) {
    if (!p || g_idx >= p->glushkovs_len || nword == 0 || nword > 8) return -1;
    ragel_c_glushkov *g = &p->glushkovs[g_idx];
    g->nword = nword;
    g->has_zw = has_zw;
    memcpy(g->chain_tgt, chain_tgt8, 8 * sizeof(uint64_t));
    memcpy(g->exc_mask, exc_mask8, 8 * sizeof(uint64_t));
    memcpy(g->last_any, last_any8, 8 * sizeof(uint64_t));
    if (reach_len > 0) {
        g->reach_flat = (uint64_t *)ragel_dup_buf(reach_flat, (size_t)reach_len * sizeof(uint64_t));
        if (!g->reach_flat) return -1;
    }
    if (exc_flw_rows > 0) {
        g->exc_flw = (uint64_t *)ragel_dup_buf(exc_flw, (size_t)exc_flw_rows * (size_t)nword * sizeof(uint64_t));
        if (!g->exc_flw) return -1;
        g->exc_flw_rows = exc_flw_rows;
    }
    return 0;
}

int ragel_c_prog_set_trie(
    ragel_c_prog *p, int which, uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_trie_out *out_flat, uint32_t out_flat_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0) return -1;
    ragel_c_trie *t = NULL;
    switch (which) {
        case 0: t = &p->raw_soi; break;
        case 1: t = &p->trim_soi; break;
        case 2: t = &p->sol_strict; p->any_sol_trie = 1; break;
        case 3: t = &p->sol_indent; p->any_sol_trie = 1; break;
        default: return -1;
    }
    t->trans = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!t->trans) return -1;
    t->trans_len = trans_len;
    if (num_states > 0) {
        t->out_start = (uint32_t *)ragel_dup_buf(out_start, (size_t)num_states * sizeof(uint32_t));
        t->out_end = (uint32_t *)ragel_dup_buf(out_end, (size_t)num_states * sizeof(uint32_t));
        if (!t->out_start || !t->out_end) return -1;
        t->num_states = num_states;
    }
    if (out_flat_len > 0) {
        t->out_flat = (ragel_c_trie_out *)ragel_dup_buf(out_flat, (size_t)out_flat_len * sizeof(ragel_c_trie_out));
        if (!t->out_flat) return -1;
        t->out_flat_len = out_flat_len;
    }
    t->enabled = 1;
    t->alpha_shift = shift;
    memcpy(t->alpha_map, alpha_map, 256);
    p->any_trie_enabled = 1;
    return 0;
}

int ragel_c_prog_add_prod(
    ragel_c_prog *p, uint8_t shift, uint16_t dead_state, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
) {
    if (!p || !alpha_map || !trans || trans_len == 0 || p->num_prods >= RAGEL_MAX_PRODS) return -1;
    ragel_c_prod *pr = &p->prods[p->num_prods++];
    pr->trans = (uint32_t *)ragel_dup_buf(trans, (size_t)trans_len * sizeof(uint32_t));
    if (!pr->trans) return -1;
    pr->trans_len = trans_len;
    if (eff_table_len > 0) {
        pr->eff_table = (ragel_c_dfa_trans_eff *)ragel_dup_buf(eff_table, (size_t)eff_table_len * sizeof(ragel_c_dfa_trans_eff));
        if (!pr->eff_table) return -1;
        pr->eff_table_len = eff_table_len;
    }
    if (effects_len > 0) {
        pr->effects = (ragel_c_dfa_eff *)ragel_dup_buf(effects, (size_t)effects_len * sizeof(ragel_c_dfa_eff));
        if (!pr->effects) return -1;
        pr->effects_len = effects_len;
    }
    pr->alpha_shift = shift;
    pr->dead_state = dead_state;
    memcpy(pr->alpha_map, alpha_map, 256);
    return 0;
}

// ==================== Out-of-Line Cold Helpers ====================

static RAGEL_NOINLINE int ragel_starter_check_yield(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, uint8_t b
) {
    if ((prog->starter_accept1_mask[b >> 6] >> (b & 63)) & 1ULL) {
        return 1;
    }
    if (i + 1 >= n) {
        return 0;
    }
    uint8_t bn = data[i + 1];
    if (((prog->starter_union_next[b][bn >> 6] >> (bn & 63)) & 1ULL) == 0) {
        return 0;
    }
    if (!prog->starter_flat || !prog->glushkovs) {
        return 1;
    }
    uint32_t ss = prog->starter_start[b];
    uint32_t se = prog->starter_end[b];
    int32_t max_k = i + 5;
    if (max_k > n) max_k = n;
    for (uint32_t si = ss; si < se; si++) {
        const ragel_c_starter *st = &prog->starter_flat[si];
        if (!st->can_accept1) {
            if (((st->next_valid[bn >> 6] >> (bn & 63)) & 1ULL) == 0) {
                continue;
            }
        }
        if (st->has_zw || st->can_accept1) {
            return 1;
        }
        const ragel_c_glushkov *gp = &prog->glushkovs[st->g_idx];
        if (gp->has_zw || gp->nword == 0 || !gp->reach_flat) {
            return 1;
        }
        int nw = (int)gp->nword;
        uint64_t state[8];
        uint64_t any_nz = 0;
        const uint64_t *r0 = gp->reach_flat + (size_t)b * (size_t)nw;
        for (int w = 0; w < nw; w++) {
            uint64_t v = st->init_bits[w] & r0[w];
            state[w] = v;
            any_nz |= v;
            if ((v & gp->last_any[w]) != 0) return 1;
        }
        if (any_nz == 0) continue;

        // Simulate read-only up to 4 bytes ahead; if runner dies without accepting, no yield!
        int alive = 1;
        for (int32_t k = i + 1; k < max_k; k++) {
            uint8_t bk = data[k];
            uint64_t next[8];
            uint64_t carry = 0;
            for (int w = 0; w < nw; w++) {
                next[w] = ((state[w] << 1) | carry) & gp->chain_tgt[w];
                carry = state[w] >> 63;
            }
            for (int w = 0; w < nw; w++) {
                uint64_t exc = state[w] & gp->exc_mask[w];
                while (exc != 0) {
                    int bit = __builtin_ctzll(exc);
                    exc &= exc - 1;
                    uint32_t pos = (uint32_t)(w * 64 + bit);
                    if (pos < gp->exc_flw_rows) {
                        const uint64_t *flw = gp->exc_flw + (size_t)pos * (size_t)nw;
                        for (int ww = 0; ww < nw; ww++) {
                            next[ww] |= flw[ww];
                        }
                    }
                }
            }
            any_nz = 0;
            const uint64_t *rk = gp->reach_flat + (size_t)bk * (size_t)nw;
            for (int w = 0; w < nw; w++) {
                uint64_t v = next[w] & rk[w];
                state[w] = v;
                any_nz |= v;
                if ((v & gp->last_any[w]) != 0) return 1;
            }
            if (any_nz == 0) {
                alive = 0;
                break;
            }
        }
        if (alive && max_k < n) {
            return 1;
        }
    }
    return 0;
}

static RAGEL_NOINLINE int ragel_has_escape_trigger_at(const uint8_t *src, int32_t i, int32_t n) {
    uint8_t b = src[i];
    switch (b) {
        case 0:
            return 1;
        case 0xc0: case 0xc1:
            return i + 1 < n && src[i + 1] >= 0x80 && src[i + 1] <= 0xbf;
        case 0xc4:
            return i + 1 < n && (src[i + 1] == 0x8a || src[i + 1] == 0x8d);
        case 0xe0:
            return i + 2 < n && src[i + 1] == 0x80 && src[i + 2] >= 0x80 && src[i + 2] <= 0xbf;
        case 0xe2:
            if (i + 2 < n && src[i + 1] == 0x80) {
                uint8_t b3 = src[i + 2];
                return (b3 >= 0x8b && b3 <= 0x8f) || (b3 >= 0xaa && b3 <= 0xae);
            }
            return 0;
        case 0xe5:
            return i + 2 < n && src[i + 1] == 0x98 && (src[i + 2] == 0x8a || src[i + 2] == 0x8d);
        case 0xef:
            return i + 2 < n && ((src[i + 1] == 0xbf && src[i + 2] == 0xbd) || (src[i + 1] == 0xbb && src[i + 2] == 0xbf) ||
                   (src[i + 1] == 0xbc && (src[i + 2] == 0x8e || src[i + 2] == 0x8f || src[i + 2] == 0x9c || src[i + 2] == 0x9e)));
        case 0xf0:
            return i + 3 < n && src[i + 1] == 0x80 && src[i + 2] == 0x80 && src[i + 3] >= 0x80 && src[i + 3] <= 0xbf;
        case '0':
            return i + 7 < n && (src[i + 1] | 0x20) == 'x' && src[i + 2] == '2' && (src[i + 3] | 0x20) == 'e' &&
                   src[i + 4] == '0' && (src[i + 5] | 0x20) == 'x' && src[i + 6] == '2' && (src[i + 7] | 0x20) == 'e';
        case '\'':
        case '"':
            return n < 512 && i > 0 && i + 1 < n && src[i + 1] == b &&
                   (ragel_alpha_lut[src[i - 1]] || src[i - 1] == '/' || src[i - 1] == '*');
        case '<':
            return i > 0 && i + 2 < n && ragel_alpha_lut[src[i - 1]] && src[i + 2] == '>' &&
                   (src[i + 1] == 'x' || src[i + 1] == 'y' || src[i + 1] == 'z' || src[i + 1] == 'X');
        case '%':
            return i + 2 < n && ((ragel_hex_lut[src[i + 1]] && ragel_hex_lut[src[i + 2]]) ||
                   src[i + 1] == 'u' || src[i + 1] == 'U' ||
                   ((src[i + 1] | 0x20) == 'b' && (src[i + 2] | 0x20) == 'g') ||
                   ((src[i + 1] | 0x20) == 'q' && (src[i + 2] | 0x20) == 'f'));
        case '\\':
            if (i + 1 < n) {
                uint8_t nx = src[i + 1];
                if (nx == '"') {
                    return (i > 0 && (src[i - 1] == '=' || src[i - 1] == '<' || src[i - 1] == '(')) ||
                           (i + 2 < n && (src[i + 2] == '<' || src[i + 2] == '>' || src[i + 2] == '=' || src[i + 2] == ';' || src[i + 2] == ',')) ||
                           (i + 5 < n && src[i + 2] == ' ' && ((src[i + 3] | 0x20) == 'o' && (src[i + 4] | 0x20) == 'r' && src[i + 5] == ' '));
                }
                if (nx == '/') {
                    return (i > 0 && src[i - 1] == '<') ||
                           (i >= 2 && src[i - 1] == ':' && i + 3 < n && src[i + 2] == '\\' && src[i + 3] == '/');
                }
                if (nx == '0' && i > 0 && i + 2 < n && ragel_alpha_lut[src[i - 1]] && ragel_alpha_lut[src[i + 2]]) return 1;
                if (nx == '\\' && i + 2 < n && (ragel_alpha_lut[src[i + 2]] || src[i + 2] == '/')) return 1;
                if (i + 5 < n && ragel_hex_lut[nx] && ragel_hex_lut[src[i + 2]] && src[i + 3] == '\\' && ragel_hex_lut[src[i + 4]] && ragel_hex_lut[src[i + 5]]) return 1;
                if (i + 2 < n && (nx == 'x' || nx == 'X' || nx == 'u' || nx == 'U' || (nx >= '0' && nx <= '7'))) return 1;
                if (ragel_alpha_lut[nx] && n < 512 && i > 0 && (src[i - 1] == '{' || src[i - 1] == ',' || (i >= 2 && src[i - 2] == '<'))) return 1;
            }
            return 0;
        case '&':
            if (i + 3 < n) {
                uint8_t nx = src[i + 1];
                return nx == '#' || nx == 'l' || nx == 'L' || nx == 'g' || nx == 'G' ||
                       nx == 'q' || nx == 'Q' || nx == 'a' || nx == 'A' ||
                       nx == 't' || nx == 'T' || nx == 'n' || nx == 'N' ||
                       nx == 'c' || nx == 'C' || nx == 's' || nx == 'S' || nx == 'r' || nx == 'R';
            }
            return 0;
        case '/':
            if (i + 3 < n && src[i + 1] == '*') {
                if (src[i + 2] == '!') {
                    if (src[i + 3] == ' ') {
                        return i + 4 < n && src[i + 4] >= '0' && src[i + 4] <= '9';
                    }
                    return src[i + 3] != '\n' && src[i + 3] != '\r' && src[i + 3] != '*';
                }
                return (src[i + 2] == '*' && src[i + 3] == '/') || (i > 0 && ragel_word_lut[src[i - 1]]);
            }
            return 0;
        case '$':
            if (i + 4 < n && src[i + 1] == '{') {
                uint8_t nx = src[i + 2];
                return nx == '$' || nx == ':' || nx == 'l' || nx == 'L' || nx == 'u' || nx == 'U' || nx == 'e' || nx == 'E';
            }
            return 0;
        default:
            return 0;
    }
}

static RAGEL_NOINLINE int ragel_eval_c_guards(
    const ragel_c_prog *prog,
    uint32_t gstart, uint32_t gend,
    const uint8_t *buf, int32_t n,
    const int32_t *regs128,
    int32_t m_from, int32_t m_to
) {
    for (uint32_t gi = gstart; gi < gend; gi++) {
        const ragel_c_guard *g = &prog->guards[gi];
        switch (g->kind) {
            case RAGEL_GUARD_LINE_START:
                if (m_from > 0) {
                    uint8_t prev = buf[m_from - 1];
                    if (prev != '\n' && prev != '\r' && prev != '\t') {
                        if (!(prev == ' ' && m_from >= 2 && (buf[m_from - 2] == ' ' || buf[m_from - 2] == '\n' || buf[m_from - 2] == '\t'))) {
                            return 0;
                        }
                    }
                }
                break;
            case RAGEL_GUARD_NEWLINE_START:
                if (m_from > 0 && buf[m_from - 1] != '\n') return 0;
                break;
            case RAGEL_GUARD_EXACT_LINE_START:
                if (m_from > 0 && buf[m_from - 1] != '\n' && buf[m_from - 1] != '\r') return 0;
                break;
            case RAGEL_GUARD_PREV_NOT:
                if (m_from > 0 && buf[m_from - 1] == g->arg_byte) return 0;
                break;
            case RAGEL_GUARD_NEXT_NOT:
                if (m_to < n && buf[m_to] == g->arg_byte) return 0;
                break;
            case RAGEL_GUARD_NOT_ENTITY_SEMI:
                if (m_from >= 0 && m_from < n && buf[m_from] == ';') {
                    int32_t lo = m_from - 9;
                    if (lo < 0) lo = 0;
                    for (int32_t k = m_from - 1; k >= lo; k--) {
                        uint8_t c = buf[k];
                        if (c == '&') {
                            if (m_from - k >= 3) return 0;
                            break;
                        }
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '#')) {
                            break;
                        }
                    }
                }
                break;
            case RAGEL_GUARD_PREV_IN_SET: {
                if (m_from <= 0) return 0;
                uint8_t pb = buf[m_from - 1];
                const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                if (((m[pb >> 6] >> (pb & 63)) & 1ULL) == 0) return 0;
                break;
            }
            case RAGEL_GUARD_NEXT_IN_SET: {
                if (m_to >= n) return 0;
                uint8_t nb = buf[m_to];
                const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                if (((m[nb >> 6] >> (nb & 63)) & 1ULL) == 0) return 0;
                break;
            }
            case RAGEL_GUARD_PREV_BOUNDARY:
                if (m_from > 0) {
                    uint8_t pb = buf[m_from - 1];
                    const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                    if (((m[pb >> 6] >> (pb & 63)) & 1ULL) == 0) return 0;
                }
                break;
            case RAGEL_GUARD_NEXT_BOUNDARY:
                if (m_to < n) {
                    uint8_t nb = buf[m_to];
                    const uint64_t *m = prog->mask_pool + ((size_t)g->mask_idx << 2);
                    if (((m[nb >> 6] >> (nb & 63)) & 1ULL) == 0) return 0;
                }
                break;
            case RAGEL_GUARD_OFFSET_BELOW_REG: {
                int32_t lim = g->arg_limit;
                if (g->arg_reg < RAGEL_MAX_REGS && regs128[g->arg_reg] > 0) {
                    lim = regs128[g->arg_reg];
                }
                if (m_from >= lim) return 0;
                break;
            }
            default:
                break;
        }
    }
    return 1;
}

static RAGEL_NOINLINE int ragel_ac_check_yield(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t next_ac
) {
    uint32_t os = prog->ac_out_start[next_ac];
    uint32_t oe = prog->ac_out_end[next_ac];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        if (ent->kind == RAGEL_AC_YIELD) {
            return 1;
        }
        if (ent->kind == RAGEL_AC_GLUSHKOV_PRECLASS) {
            int32_t m_from = i + 1 - (int32_t)ent->lit_len;
            if (m_from > 0) {
                if (!ent->case_exact || memcmp(data + m_from, prog->raw_bytes_pool + ent->raw_off, ent->lit_len) == 0) {
                    uint8_t pb = data[m_from - 1];
                    const uint64_t *pm = prog->mask_pool + ((size_t)ent->pre_mask_idx << 2);
                    if ((pm[pb >> 6] >> (pb & 63)) & 1ULL) {
                        return 1;
                    }
                }
            }
        }
    }
    return 0;
}

static inline int ragel_match_prev_step_to(
    const int32_t *buf, uint32_t idx, int32_t m_from, int32_t m_to, int32_t max_gap
) {
    uint32_t off = idx << 2;
    for (uint32_t s = 0; s < RAGEL_STEP_HIST_SLOTS; s++) {
        int32_t t = buf[off + s];
        if (t < 0) return 0;
        int32_t gap = m_from - t;
        if (gap >= -1 && m_to > t) {
            return (max_gap <= 0 || gap <= max_gap) ? 1 : 0;
        }
    }
    return 0;
}

static inline int ragel_match_prev_step_to_with_start(
    const int32_t *buf, const int32_t *starts, uint32_t idx,
    int32_t m_from, int32_t m_to, int32_t max_gap, int32_t *out_start
) {
    uint32_t off = idx << 2;
    for (uint32_t s = 0; s < RAGEL_STEP_HIST_SLOTS; s++) {
        int32_t t = buf[off + s];
        if (t < 0) return 0;
        int32_t gap = m_from - t;
        if (gap >= -1 && m_to > t) {
            if (max_gap <= 0 || gap <= max_gap) {
                *out_start = starts[off + s];
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static inline void ragel_record_step_to(int32_t *buf, uint32_t idx, int32_t m_to) {
    uint32_t off = idx << 2;
    int32_t t0 = buf[off];
    if (m_to <= t0) return;
    if (t0 < 0) {
        buf[off] = m_to;
        return;
    }
    int32_t t1 = buf[off + 1];
    int32_t t2 = buf[off + 2];
    int32_t t3 = buf[off + 3];
    if (t3 < 0) {
        if (t2 >= 0) buf[off + 3] = t2;
        else if (t1 >= 0) buf[off + 3] = t1;
        else buf[off + 3] = t0;
    }
    if (t2 < 0 || m_to - t0 >= 2) {
        buf[off + 2] = t0;
    } else if (t1 >= 0 && t0 - t1 >= 2) {
        buf[off + 2] = t1;
    }
    buf[off + 1] = t0;
    buf[off] = m_to;
}

static inline void ragel_record_step_to_with_start(
    int32_t *buf, int32_t *starts, uint32_t idx, int32_t m_to, int32_t start_from
) {
    uint32_t off = idx << 2;
    int32_t t0 = buf[off];
    if (m_to < t0) return;
    if (m_to == t0) {
        if (start_from >= 0 && (starts[off] < 0 || start_from < starts[off])) {
            starts[off] = start_from;
        }
        return;
    }
    if (t0 < 0) {
        buf[off] = m_to;
        starts[off] = start_from;
        return;
    }
    int32_t s0 = starts[off];
    int32_t s1 = starts[off + 1];
    int32_t s2 = starts[off + 2];
    int32_t t1 = buf[off + 1];
    int32_t t2 = buf[off + 2];
    int32_t t3 = buf[off + 3];
    if (t3 < 0) {
        if (t2 >= 0) {
            buf[off + 3] = t2;
            starts[off + 3] = s2;
        } else if (t1 >= 0) {
            buf[off + 3] = t1;
            starts[off + 3] = s1;
        } else {
            buf[off + 3] = t0;
            starts[off + 3] = s0;
        }
    }
    if (t2 < 0 || m_to - t0 >= 2) {
        buf[off + 2] = t0;
        starts[off + 2] = s0;
    } else if (t1 >= 0 && t0 - t1 >= 2) {
        buf[off + 2] = t1;
        starts[off + 2] = s1;
    }
    buf[off + 1] = t0;
    starts[off + 1] = s0;
    buf[off] = m_to;
    starts[off] = start_from;
}

static inline uint32_t ragel_propagate_opt_steps(
    int32_t *buf, uint32_t base, uint32_t k, uint32_t L, uint32_t opt_mask, int32_t m_to
) {
    ragel_record_step_to(buf, base + k, m_to);
    uint32_t cur = k;
    while (cur + 1 < L && ((opt_mask & (1U << (cur + 1))) != 0)) {
        cur++;
        ragel_record_step_to(buf, base + cur, m_to);
    }
    return cur;
}

static inline uint32_t ragel_propagate_opt_steps_with_start(
    int32_t *buf, int32_t *starts, uint32_t base, uint32_t k, uint32_t L,
    uint32_t opt_mask, int32_t m_to, int32_t start_from
) {
    ragel_record_step_to_with_start(buf, starts, base + k, m_to, start_from);
    uint32_t cur = k;
    while (cur + 1 < L && ((opt_mask & (1U << (cur + 1))) != 0)) {
        cur++;
        ragel_record_step_to_with_start(buf, starts, base + cur, m_to, start_from);
    }
    return cur;
}

static RAGEL_NOINLINE void ragel_ac_commit(
    const ragel_c_prog *prog, const uint8_t *data, int32_t i, int32_t n, int32_t ac_state,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    int32_t *slots128, const int32_t *regs128,
    uint64_t *pend_suffix_flags, uint64_t *pend_suffix_unf,
    uint16_t *cat_hits16, uint16_t *bigram256,
    int32_t *step_last_to, int32_t *step_unfenced_to, int32_t *step_unf_start,
    uint8_t *max_step_reached, uint8_t *max_unfenced_step,
    int32_t *last_hit_end, int32_t *last_unfenced_end,
    uint16_t *chain_hits, uint16_t *unfenced_hits, uint16_t *fenced_hits,
    int32_t *unfenced_span_from, int32_t *unfenced_span_to
) {
    uint32_t os = prog->ac_out_start[ac_state];
    uint32_t oe = prog->ac_out_end[ac_state];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_ac_out *ent = &prog->ac_out_flat[oi];
        if (ent->kind == RAGEL_AC_GLUSHKOV_PRECLASS) continue;
        int32_t m_from = i + 1 - (int32_t)ent->lit_len;
        if (m_from < 0) continue;
        if (ent->case_exact && memcmp(data + m_from, prog->raw_bytes_pool + ent->raw_off, ent->lit_len) != 0) {
            continue;
        }
        if (ent->kind == RAGEL_AC_TRIM_SUFFIX) {
            uint8_t w = ent->suffix_bit >> 6;
            uint64_t bit = 1ULL << (ent->suffix_bit & 63);
            pend_suffix_flags[w] |= bit;
            if ((st->ctx & RAGEL_CTX_CODE_FENCE_MASK) == 0) pend_suffix_unf[w] |= bit;
            st->has_pending_trim = 1;
            continue;
        }
        int32_t m_to = i + 1;
        for (uint32_t bi = ent->bind_start; bi < ent->bind_end; bi++) {
            const ragel_c_pure_bind *pb = &prog->pure_binds[bi];
            if (pb->guard_start < pb->guard_end) {
                if (!ragel_eval_c_guards(prog, pb->guard_start, pb->guard_end, data, n, regs128, m_from, m_to)) {
                    continue;
                }
            }

            // 1. Inline ContextFlag Gate transitions
            if (pb->g_op != RAGEL_GATE_NONE) {
                uint16_t gf = pb->g_flag;
                switch (pb->g_op) {
                    case RAGEL_GATE_TOGGLE:
                        st->ctx ^= gf;
                        if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                        break;
                    case RAGEL_GATE_ENTER:
                        if ((st->ctx & gf) == 0) {
                            st->ctx |= gf;
                            if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                        }
                        break;
                    case RAGEL_GATE_EXIT:
                        if ((st->ctx & gf) != 0) {
                            st->ctx &= (uint16_t)(~gf);
                            if ((gf & RAGEL_CTX_CODE_FENCE_MASK) != 0) st->total_fence_toggles++;
                        }
                        break;
                    default:
                        break;
                }
            }

            uint8_t is_fenced = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;

            // 2. Compiled FlagIDs & SlotIDs
            for (uint32_t fi = pb->flag_start; fi < pb->flag_end; fi++) {
                uint16_t f = prog->flag_pool[fi];
                if (f < RAGEL_MAX_FLAGS) {
                    uint16_t w = f >> 6;
                    uint64_t bit = 1ULL << (f & 63);
                    flags16[w] |= bit;
                    if (!is_fenced) unf_flags16[w] |= bit;
                    st->dirty_flag_words |= 1U << w;
                }
            }
            for (uint32_t si = pb->slot_start; si < pb->slot_end; si++) {
                const ragel_c_slot_delta *sd = &prog->slot_pool[si];
                if (sd->slot < RAGEL_MAX_SLOTS) {
                    slots128[sd->slot] += sd->delta;
                    st->dirty_slot_mask[sd->slot >> 6] |= 1ULL << (sd->slot & 63);
                }
            }

            // 3. 1st-order Category hits & 2nd-order Bigram matrix
            if (pb->primary_cat > 0) {
                uint8_t cat = pb->primary_cat - 1;
                if (cat < RAGEL_MAX_CATEGORIES) {
                    if (m_from != st->prev_cat_from || !st->has_prev_cat || cat != st->prev_cat) {
                        if (cat_hits16[cat] < 0xffffU) {
                            cat_hits16[cat]++;
                        }
                        st->dirty_cat_mask |= (uint16_t)(1U << cat);
                        if (st->has_prev_cat) {
                            uint32_t bidx = ((uint32_t)st->prev_cat << 4) | (uint32_t)cat;
                            if (bigram256[bidx] < 0xffffU) {
                                bigram256[bidx]++;
                            }
                            st->dirty_bigram_row |= (uint16_t)(1U << st->prev_cat);
                        }
                        st->prev_cat = cat;
                        st->prev_cat_from = m_from;
                        st->has_prev_cat = 1;
                    }
                }
            }

            // 4. Advance active multi-step chains
            for (uint32_t ai = pb->adv_start; ai < pb->adv_end; ai++) {
                const ragel_c_advance_edge *adv = &prog->adv_pool[ai];
                uint32_t cid = adv->chain_id;
                if (cid >= prog->num_chains) continue;
                const ragel_c_chain_meta *cm = &prog->chains[cid];
                uint32_t base = cm->step_base;
                uint32_t k = adv->step_idx;
                uint32_t L = cm->total_steps;
                uint32_t opt_mask = cm->opt_mask;

                if (ragel_match_prev_step_to(step_last_to, base + k - 1, m_from, m_to, adv->max_gap)) {
                    if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                        st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
                    }
                    uint32_t reach_k = ragel_propagate_opt_steps(step_last_to, base, k, L, opt_mask, m_to);
                    if ((uint8_t)(reach_k + 1) > max_step_reached[cid]) {
                        max_step_reached[cid] = (uint8_t)(reach_k + 1);
                    }
                    if (reach_k + 1 == L && m_to > last_hit_end[cid]) {
                        last_hit_end[cid] = m_to;
                        if (chain_hits[cid] < 0xffffU) chain_hits[cid]++;
                        if (is_fenced && fenced_hits[cid] < 0xffffU) fenced_hits[cid]++;
                    }
                }

                if (!is_fenced) {
                    int32_t orig_start = -1;
                    if (ragel_match_prev_step_to_with_start(step_unfenced_to, step_unf_start, base + k - 1, m_from, m_to, adv->max_gap, &orig_start)) {
                        if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                            st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
                        }
                        if (orig_start < 0) orig_start = m_from;
                        uint32_t reach_uk = ragel_propagate_opt_steps_with_start(step_unfenced_to, step_unf_start, base, k, L, opt_mask, m_to, orig_start);
                        if ((uint8_t)(reach_uk + 1) >= max_unfenced_step[cid]) {
                            if ((uint8_t)(reach_uk + 1) > max_unfenced_step[cid] || unfenced_span_from[cid] < 0) {
                                unfenced_span_from[cid] = orig_start;
                                unfenced_span_to[cid] = m_to;
                            }
                            max_unfenced_step[cid] = (uint8_t)(reach_uk + 1);
                        }
                        if (reach_uk + 1 == L && m_to > last_unfenced_end[cid]) {
                            last_unfenced_end[cid] = m_to;
                            unfenced_span_from[cid] = orig_start;
                            unfenced_span_to[cid] = m_to;
                            if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                        }
                    }
                }
            }

            // 5. Shared entry triggers (step 0)
            for (uint32_t ei = pb->ent_start; ei < pb->ent_end; ei++) {
                uint32_t cid = prog->entry_pool[ei];
                if (cid >= prog->num_chains) continue;
                const ragel_c_chain_meta *cm = &prog->chains[cid];
                uint32_t base = cm->step_base;
                uint32_t L = cm->total_steps;
                uint32_t opt_mask = cm->opt_mask;
                if ((cid >> 6) < RAGEL_DIRTY_CHAIN_WORDS) {
                    st->dirty_chain_mask[cid >> 6] |= 1ULL << (cid & 63);
                }

                uint32_t reach0 = ragel_propagate_opt_steps(step_last_to, base, 0, L, opt_mask, m_to);
                if ((uint8_t)(reach0 + 1) > max_step_reached[cid]) {
                    max_step_reached[cid] = (uint8_t)(reach0 + 1);
                }
                if (reach0 + 1 == L && m_to > last_hit_end[cid]) {
                    last_hit_end[cid] = m_to;
                    if (chain_hits[cid] < 0xffffU) chain_hits[cid]++;
                    if (is_fenced && fenced_hits[cid] < 0xffffU) fenced_hits[cid]++;
                }

                if (!is_fenced) {
                    uint32_t reach_u0 = ragel_propagate_opt_steps_with_start(step_unfenced_to, step_unf_start, base, 0, L, opt_mask, m_to, m_from);
                    if ((uint8_t)(reach_u0 + 1) > max_unfenced_step[cid]) {
                        max_unfenced_step[cid] = (uint8_t)(reach_u0 + 1);
                        unfenced_span_from[cid] = m_from;
                        unfenced_span_to[cid] = m_to;
                    } else if ((uint8_t)(reach_u0 + 1) == max_unfenced_step[cid] && max_unfenced_step[cid] < (uint8_t)L &&
                               m_to == unfenced_span_to[cid] && (unfenced_span_from[cid] < 0 || m_from < unfenced_span_from[cid])) {
                        unfenced_span_from[cid] = m_from;
                    }
                    if (reach_u0 + 1 == L && m_to > last_unfenced_end[cid]) {
                        last_unfenced_end[cid] = m_to;
                        unfenced_span_from[cid] = m_from;
                        unfenced_span_to[cid] = m_to;
                        if (unfenced_hits[cid] < 0xffffU) unfenced_hits[cid]++;
                    } else if (reach_u0 + 1 == L && m_to == last_unfenced_end[cid] && m_to == unfenced_span_to[cid] && m_from < unfenced_span_from[cid]) {
                        unfenced_span_from[cid] = m_from;
                    }
                }
            }
        }
    }
}

typedef struct {
    uint16_t raw_soi, trim_soi, sol_strict, sol_indent;
    uint8_t  in_lead_trim, in_line_indent;
    int32_t  trim_start, sol_strict_start, sol_indent_start;
    uint16_t raw_soi_hit, trim_soi_hit, sol_strict_hit, sol_indent_hit;
} ragel_trie_step_res;

static inline int ragel_trie_state_pure(const ragel_c_trie *t, uint16_t state) {
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        if (!t->out_flat[oi].pure_ok) return 0;
    }
    return 1;
}

static RAGEL_NOINLINE int ragel_tries_precheck(
    const ragel_c_prog *prog, const ragel_c_scan_state *st, uint8_t b, int32_t i,
    ragel_trie_step_res *out
) {
    uint16_t raw_soi = st->raw_soi_state;
    uint16_t trim_soi = st->trim_soi_state;
    uint8_t in_lead_trim = st->in_lead_trim;
    uint16_t sol_strict = st->sol_strict_state;
    uint16_t sol_indent = st->sol_indent_state;
    uint8_t in_line_indent = st->in_line_indent;

    out->raw_soi = raw_soi;
    out->trim_soi = trim_soi;
    out->in_lead_trim = in_lead_trim;
    out->trim_start = st->trim_start_idx;
    out->sol_strict = sol_strict;
    out->sol_strict_start = st->sol_strict_start;
    out->sol_indent = sol_indent;
    out->sol_indent_start = st->sol_indent_start;
    out->in_line_indent = in_line_indent;
    out->raw_soi_hit = RAGEL_DEAD_DFA_STATE;
    out->trim_soi_hit = RAGEL_DEAD_DFA_STATE;
    out->sol_strict_hit = RAGEL_DEAD_DFA_STATE;
    out->sol_indent_hit = RAGEL_DEAD_DFA_STATE;

    if (prog->raw_soi.enabled && raw_soi != RAGEL_DEAD_DFA_STATE) {
        uint32_t v = prog->raw_soi.trans[((uint32_t)raw_soi << prog->raw_soi.alpha_shift) | prog->raw_soi.alpha_map[b]];
        out->raw_soi = (uint16_t)v;
        if (v & 0x80000000U) {
            if (!ragel_trie_state_pure(&prog->raw_soi, out->raw_soi)) return 1;
            out->raw_soi_hit = out->raw_soi;
        }
    }
    if (prog->trim_soi.enabled) {
        if (in_lead_trim) {
            if (!ragel_trim_ws_lut[b]) {
                out->in_lead_trim = 0;
                out->trim_start = i;
                if (trim_soi != RAGEL_DEAD_DFA_STATE) {
                    uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
                    out->trim_soi = (uint16_t)v;
                    if (v & 0x80000000U) {
                        if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi)) return 1;
                        out->trim_soi_hit = out->trim_soi;
                    }
                }
            }
        } else if (trim_soi != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->trim_soi.trans[((uint32_t)trim_soi << prog->trim_soi.alpha_shift) | prog->trim_soi.alpha_map[b]];
            out->trim_soi = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->trim_soi, out->trim_soi)) return 1;
                out->trim_soi_hit = out->trim_soi;
            }
        }
    }
    if (prog->sol_strict.enabled) {
        if (sol_strict != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_strict.trans[((uint32_t)sol_strict << prog->sol_strict.alpha_shift) | prog->sol_strict.alpha_map[b]];
            out->sol_strict = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_strict, out->sol_strict)) return 1;
                out->sol_strict_hit = out->sol_strict;
            }
        }
        if (b == '\n' || b == '\r') {
            out->sol_strict = 0;
            out->sol_strict_start = i + 1;
        }
    }
    if (prog->sol_indent.enabled) {
        if (b == '\n' || b == '\r') {
            if (sol_indent != RAGEL_DEAD_DFA_STATE && !in_line_indent) {
                uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
                out->sol_indent = (uint16_t)v;
                if (v & 0x80000000U) {
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
                    out->sol_indent_hit = out->sol_indent;
                }
            }
            out->sol_indent = 0;
            out->in_line_indent = 1;
            out->sol_indent_start = i + 1;
        } else if (in_line_indent) {
            if (b != ' ' && b != '\t') {
                out->in_line_indent = 0;
                out->sol_indent_start = i;
                uint32_t v = prog->sol_indent.trans[prog->sol_indent.alpha_map[b]];
                out->sol_indent = (uint16_t)v;
                if (v & 0x80000000U) {
                    if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
                    out->sol_indent_hit = out->sol_indent;
                }
            }
        } else if (sol_indent != RAGEL_DEAD_DFA_STATE) {
            uint32_t v = prog->sol_indent.trans[((uint32_t)sol_indent << prog->sol_indent.alpha_shift) | prog->sol_indent.alpha_map[b]];
            out->sol_indent = (uint16_t)v;
            if (v & 0x80000000U) {
                if (!ragel_trie_state_pure(&prog->sol_indent, out->sol_indent)) return 1;
                out->sol_indent_hit = out->sol_indent;
            }
        }
    }
    return 0;
}

static RAGEL_NOINLINE void ragel_trie_apply_one(
    const ragel_c_trie *t, uint16_t state, int is_exact_soi, uint8_t in_fence,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
    uint32_t os = t->out_start[state];
    uint32_t oe = t->out_end[state];
    for (uint32_t oi = os; oi < oe; oi++) {
        const ragel_c_trie_out *ent = &t->out_flat[oi];
        if (is_exact_soi && ent->exact_trim) {
            uint8_t w = ent->exact_bit >> 6;
            uint64_t bit = 1ULL << (ent->exact_bit & 63);
            pend_exact_flags[w] |= bit;
            if (!in_fence) pend_exact_unf[w] |= bit;
            st->has_pending_trim = 1;
            continue;
        }
        if (ent->has_flag && ent->flag < RAGEL_MAX_FLAGS) {
            uint16_t w = ent->flag >> 6;
            uint64_t bit = 1ULL << (ent->flag & 63);
            flags16[w] |= bit;
            if (!in_fence) unf_flags16[w] |= bit;
            st->dirty_flag_words |= 1U << w;
        }
    }
}

static RAGEL_NOINLINE void ragel_tries_commit(
    const ragel_c_prog *prog, const ragel_trie_step_res *tres, uint8_t in_fence,
    ragel_c_scan_state *st,
    uint64_t *flags16, uint64_t *unf_flags16,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf
) {
    st->raw_soi_state = tres->raw_soi;
    st->trim_soi_state = tres->trim_soi;
    st->in_lead_trim = tres->in_lead_trim;
    st->trim_start_idx = tres->trim_start;
    st->sol_strict_state = tres->sol_strict;
    st->sol_strict_start = tres->sol_strict_start;
    st->sol_indent_state = tres->sol_indent;
    st->sol_indent_start = tres->sol_indent_start;
    st->in_line_indent = tres->in_line_indent;
    if (tres->raw_soi_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->raw_soi, tres->raw_soi_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->trim_soi_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->trim_soi, tres->trim_soi_hit, 1, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_strict_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->sol_strict, tres->sol_strict_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
    if (tres->sol_indent_hit != RAGEL_DEAD_DFA_STATE) {
        ragel_trie_apply_one(&prog->sol_indent, tres->sol_indent_hit, 0, in_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
    }
}

typedef struct {
    uint64_t next_active;
    uint64_t eff_mask;
    uint16_t next_states[RAGEL_MAX_PRODS];
    uint32_t eff_idx[RAGEL_MAX_PRODS];
} ragel_prod_step_res;

static RAGEL_NOINLINE int ragel_prods_precheck(
    const ragel_c_prog *prog, const ragel_c_scan_state *st, uint64_t active_prod, uint8_t b,
    ragel_prod_step_res *out
) {
    uint64_t next_active = active_prod;
    uint64_t eff_mask = 0;
    uint64_t pm = active_prod;
    while (pm != 0) {
        int pi = __builtin_ctzll(pm);
        pm &= pm - 1;
        const ragel_c_prod *pr = &prog->prods[pi];
        uint32_t v = pr->trans[((uint32_t)st->prod_states[pi] << pr->alpha_shift) | pr->alpha_map[b]];
        uint16_t ns;
        if (RAGEL_UNLIKELY(v & 0x80000000U)) {
            uint32_t eidx = v & 0x7fffffffU;
            const ragel_c_dfa_trans_eff *ed = &pr->eff_table[eidx];
            if (!ed->pure_ok) return 1;
            ns = ed->next_state;
            out->eff_idx[pi] = eidx;
            eff_mask |= 1ULL << pi;
        } else {
            ns = (uint16_t)v;
        }
        out->next_states[pi] = ns;
        if (ns == pr->dead_state) {
            next_active &= ~(1ULL << pi);
        }
    }
    out->next_active = next_active;
    out->eff_mask = eff_mask;
    return 0;
}

static RAGEL_NOINLINE void ragel_prods_commit(
    const ragel_c_prog *prog, ragel_c_scan_state *st, uint64_t active_prod, const ragel_prod_step_res *pres,
    uint8_t in_fence, uint64_t *flags16, uint64_t *unf_flags16, int32_t *slots128, int32_t *regs128
) {
    if (RAGEL_UNLIKELY(pres->eff_mask != 0)) {
        uint64_t pm = pres->eff_mask;
        while (pm != 0) {
            int pi = __builtin_ctzll(pm);
            pm &= pm - 1;
            const ragel_c_prod *pr = &prog->prods[pi];
            const ragel_c_dfa_trans_eff *ed = &pr->eff_table[pres->eff_idx[pi]];
            for (uint32_t ei = ed->eff_start; ei < ed->eff_end; ei++) {
                const ragel_c_dfa_eff *eff = &pr->effects[ei];
                switch (eff->op) {
                    case RAGEL_DFA_EFF_SET_FLAG:
                        if (eff->id < RAGEL_MAX_FLAGS) {
                            uint16_t w = eff->id >> 6;
                            uint64_t bit = 1ULL << (eff->id & 63);
                            flags16[w] |= bit;
                            if (!in_fence) unf_flags16[w] |= bit;
                            st->dirty_flag_words |= 1U << w;
                        }
                        break;
                    case RAGEL_DFA_EFF_CLEAR_FLAG:
                        if (eff->id < RAGEL_MAX_FLAGS) {
                            uint16_t w = eff->id >> 6;
                            uint64_t bit = 1ULL << (eff->id & 63);
                            flags16[w] &= ~bit;
                            unf_flags16[w] &= ~bit;
                        }
                        break;
                    case RAGEL_DFA_EFF_ADD_SLOT:
                        if (eff->id < RAGEL_MAX_SLOTS) {
                            slots128[eff->id] += eff->val;
                            st->dirty_slot_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    case RAGEL_DFA_EFF_SET_SLOT_MAX:
                        if (eff->id < RAGEL_MAX_SLOTS && eff->val > slots128[eff->id]) {
                            slots128[eff->id] = eff->val;
                            st->dirty_slot_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    case RAGEL_DFA_EFF_SET_REG:
                        if (eff->id < RAGEL_MAX_REGS) {
                            regs128[eff->id] = eff->val;
                            st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    case RAGEL_DFA_EFF_ADD_REG:
                        if (eff->id < RAGEL_MAX_REGS) {
                            regs128[eff->id] += eff->val;
                            st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    case RAGEL_DFA_EFF_SET_REG_MAX:
                        if (eff->id < RAGEL_MAX_REGS && eff->val > regs128[eff->id]) {
                            regs128[eff->id] = eff->val;
                            st->dirty_reg_mask[eff->id >> 6] |= 1ULL << (eff->id & 63);
                        }
                        break;
                    default:
                        break;
                }
            }
        }
    }
    uint64_t pm = active_prod;
    while (pm != 0) {
        int pi = __builtin_ctzll(pm);
        pm &= pm - 1;
        st->prod_states[pi] = pres->next_states[pi];
    }
    st->active_prod_mask = pres->next_active;
}

static RAGEL_NOINLINE double ragel_win24_entropy(const uint8_t *seg, uint8_t *f) {
    uint8_t touched[24];
    int nt = 0;
    for (int j = 0; j < 24; j++) {
        uint8_t b = seg[j];
        if (f[b] == 0) {
            touched[nt++] = b;
        }
        f[b]++;
    }
    double sum = 0.0;
    for (int k = 0; k < nt; k++) {
        uint8_t b = touched[k];
        int c = (int)f[b];
        f[b] = 0;
        if (c > 1) {
            sum += ragel_win24_clog2c[c];
        }
    }
    double h = ragel_win24_log2_24 - sum * (1.0 / 24.0);
    return h < 0.0 ? 0.0 : h;
}

static RAGEL_NOINLINE void ragel_b64_step(ragel_c_scan_state *st, uint8_t b, int32_t i, uint8_t in_fence) {
    if (!st->b64_jwt_matched) {
        if (st->b64_jwt_active) {
            if (ragel_b64_body_lut[b]) {
                st->b64_jwt_end = i + 1;
            } else {
                int32_t l = st->b64_jwt_end - st->b64_jwt_start;
                if (l >= 12 && l <= 320) {
                    st->b64_jwt_matched = 1;
                }
                st->b64_jwt_active = 0;
                st->b64_jwt_pos = 0;
            }
        }
        if (!st->b64_jwt_matched && !st->b64_jwt_active) {
            int32_t jp = st->b64_jwt_pos;
            if (jp == 0) {
                if (b == 'e') st->b64_jwt_pos = 1;
            } else if (jp == 1) {
                if (b == 'y') st->b64_jwt_pos = 2;
                else if (b == 'e') st->b64_jwt_pos = 1;
                else st->b64_jwt_pos = 0;
            } else {
                if (b == 'J') {
                    st->b64_jwt_active = 1;
                    st->b64_jwt_start = i - 2;
                    st->b64_jwt_end = i + 1;
                    st->b64_jwt_in_fence = in_fence;
                    st->b64_jwt_pos = 0;
                } else if (b == 'e') {
                    st->b64_jwt_pos = 1;
                } else {
                    st->b64_jwt_pos = 0;
                }
            }
        }
    }

    if (ragel_b64_body_lut[b]) {
        if (st->b64_cur_pad > 0) {
            int32_t l = i - st->b64_cur_start;
            if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = i;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
            st->b64_cur_start = i;
            st->b64_cur_pad = 0;
            st->b64_cur_in_fence = in_fence;
        } else if (st->b64_cur_start < 0) {
            st->b64_cur_start = i;
            st->b64_cur_in_fence = in_fence;
        }
    } else if (b == '=') {
        if (st->b64_cur_start >= 0 && st->b64_cur_pad < 2) {
            st->b64_cur_pad++;
            if (st->b64_cur_pad == 2) {
                int32_t end = i + 1;
                int32_t l = end - st->b64_cur_start;
                if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                    st->b64_best_from = st->b64_cur_start;
                    st->b64_best_to = end;
                    st->b64_best_in_fence = st->b64_cur_in_fence;
                }
                st->b64_cur_start = -1;
                st->b64_cur_pad = 0;
            }
        }
    } else if (st->b64_cur_start >= 0) {
        int32_t l = i - st->b64_cur_start;
        if (st->b64_cur_pad > 0) {
            if (l >= 12 && l > st->b64_best_to - st->b64_best_from) {
                st->b64_best_from = st->b64_cur_start;
                st->b64_best_to = i;
                st->b64_best_in_fence = st->b64_cur_in_fence;
            }
        } else if (l > st->b64_best_to - st->b64_best_from) {
            st->b64_best_from = st->b64_cur_start;
            st->b64_best_to = i;
            st->b64_best_in_fence = st->b64_cur_in_fence;
        }
        st->b64_cur_start = -1;
        st->b64_cur_pad = 0;
    }
}

static RAGEL_NOINLINE void ragel_morph_bracket_quote(ragel_c_scan_state *st, uint8_t mb, uint8_t b) {
    st->prev_case = 0;
    switch (mb) {
        case 3:
            st->round_depth++;
            if (st->round_depth > st->raw_max_nest) st->raw_max_nest = st->round_depth;
            st->cur_bracket_depth++;
            break;
        case 4:
            if (st->round_depth > 0) st->round_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 5:
            st->sq_depth++;
            if (st->sq_depth > st->raw_max_nest) st->raw_max_nest = st->sq_depth;
            st->cur_bracket_depth++;
            break;
        case 6:
            if (st->sq_depth > 0) st->sq_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 7:
            st->curly_depth++;
            if (st->curly_depth > st->raw_max_nest) st->raw_max_nest = st->curly_depth;
            st->cur_bracket_depth++;
            break;
        case 8:
            if (st->curly_depth > 0) st->curly_depth--;
            else st->bracket_imb++;
            if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
            break;
        case 9:
            if (st->cur_quote_byte == 0) st->cur_quote_byte = b;
            else if (st->cur_quote_byte == b) st->cur_quote_byte = 0;
            break;
    }
}

static inline void ragel_sketch_push_fast(ragel_c_scan_state *restrict st, uint8_t raw_byte) {
    uint8_t lb = ragel_lower_lut[raw_byte];
    int32_t cnt = st->sk_cnt;
    if (RAGEL_LIKELY(cnt >= 3)) {
        uint64_t g3 = st->sk_g3;
        uint64_t h = (g3 ^ 0x517cc1b727220a95ULL) * 0xbf58476d1ce4e5b9ULL;
        h ^= h >> 27;
        h *= 0x94d049bb133111ebULL;
        h ^= h >> 31;
        int bucket = (int)(h % 12ULL);
        st->sk_acc[bucket] += (((h >> 5) & 1ULL) == 0) ? 1.0f : -1.0f;
        uint64_t g4 = (g3 << 8) | (uint64_t)lb;
        uint64_t h4 = (g4 ^ 0x9e3779b97f4a7c15ULL) * 0x94d049bb133111ebULL;
        h4 ^= h4 >> 29;
        int b4 = (int)(h4 % 12ULL);
        st->sk_acc[b4] += (((h4 >> 6) & 1ULL) == 0) ? 0.75f : -0.75f;
        st->sk_g3 = g4 & 0xffffffULL;
        st->sk_cnt = cnt + 1;
    } else if (cnt == 0) {
        st->sk_b0 = lb;
        st->sk_cnt = 1;
    } else if (cnt == 1) {
        st->sk_b1 = lb;
        st->sk_cnt = 2;
    } else {
        st->sk_g3 = ((uint64_t)st->sk_b0 << 16) | ((uint64_t)st->sk_b1 << 8) | (uint64_t)lb;
        st->sk_cnt = 3;
    }
}

static RAGEL_NOINLINE void ragel_clear_pending_trim(
    ragel_c_scan_state *st,
    uint64_t *pend_exact_flags, uint64_t *pend_exact_unf,
    uint64_t *pend_suffix_flags, uint64_t *pend_suffix_unf
) {
    st->has_pending_trim = 0;
    for (int pw = 0; pw < RAGEL_PENDING_WORDS; pw++) {
        pend_exact_flags[pw] = 0;
        pend_exact_unf[pw] = 0;
        pend_suffix_flags[pw] = 0;
        pend_suffix_unf[pw] = 0;
    }
}

// ==================== Register-Clean Main Entry ====================

int32_t ragel_scan_raw_fast(
    const ragel_c_prog *restrict prog,
    const uint8_t *restrict data,
    const uint8_t *restrict role_lut,
    ragel_c_scan_state *restrict st,
    uint32_t *restrict freq256,
    int64_t *restrict head_roles6,
    int64_t *restrict tail_roles6,
    int64_t *restrict trans36,
    uint8_t *restrict win24_freq256,
    uint64_t *restrict flags16,
    uint64_t *restrict unf_flags16,
    int32_t *restrict slots128,
    int32_t *restrict regs128,
    uint64_t *restrict pend_exact_flags,
    uint64_t *restrict pend_exact_unf,
    uint64_t *restrict pend_suffix_flags,
    uint64_t *restrict pend_suffix_unf,
    uint16_t *restrict cat_hits16,
    uint16_t *restrict bigram256,
    int32_t *restrict step_last_to,
    int32_t *restrict step_unfenced_to,
    int32_t *restrict step_unf_start,
    uint8_t *restrict max_step_reached,
    uint8_t *restrict max_unfenced_step,
    int32_t *restrict last_hit_end,
    int32_t *restrict last_unfenced_end,
    uint16_t *restrict chain_hits,
    uint16_t *restrict unfenced_hits,
    uint16_t *restrict fenced_hits,
    int32_t *restrict unfenced_span_from,
    int32_t *restrict unfenced_span_to
) {
    int32_t i = st->pos;
    const int32_t scan_limit = st->scan_limit;
    const int32_t n = st->n;
    const int32_t dec_limit = st->dec_limit;
    const uint8_t track_only = st->track_only;
    const uint8_t collect_morph = st->collect_morph;
    const uint8_t has_role_lut = st->has_role_lut && (role_lut != NULL);
    const uint8_t need_qb = st->need_quote_bracket;
    const uint8_t enable_sk = st->enable_sketch12;
    const uint8_t enable_b64 = st->enable_b64;
    const uint8_t enable_dec = st->enable_inline_decode;

    const uint8_t ac_use32 = prog->ac_use32;
    const uint8_t ac_shift = prog->ac_alpha_shift;
    const uint8_t *restrict ac_amap = prog->ac_alpha_map;
    const uint16_t *restrict ac_t16 = prog->ac_trans16;
    const uint32_t *restrict ac_t32 = prog->ac_trans32;
    const uint8_t *restrict ac_pure = prog->ac_state_pure;
    const uint8_t any_trie = prog->any_trie_enabled;
    const uint8_t any_sol = prog->any_sol_trie;

    int32_t ac_state = st->ac_state;
    uint64_t active_prod = st->active_prod_mask;

    for (; i < scan_limit; i++) {
        uint8_t b = data[i];

        // 1. Escape pre-check
        if (enable_dec && i < dec_limit && RAGEL_UNLIKELY(ragel_escape_cand_lut[b])) {
            if (RAGEL_UNLIKELY(ragel_has_escape_trigger_at(data, i, dec_limit))) {
                break;
            }
        }

        // 2. Glushkov starter pre-check (read-only 4B NFA dead-filter kills `;\n!` in C99!)
        if (RAGEL_UNLIKELY((prog->starter_mask[b >> 6] >> (b & 63)) & 1ULL)) {
            if (RAGEL_UNLIKELY(ragel_starter_check_yield(prog, data, i, n, b))) {
                break;
            }
        }

        // 3. AC DFA transition (pure-leaf states skip yield check completely!)
        int32_t next_ac;
        int ac_has_out;
        if (RAGEL_LIKELY(!ac_use32)) {
            uint16_t nxt = ac_t16[((uint32_t)ac_state << ac_shift) | ac_amap[b]];
            next_ac = (int32_t)(nxt & 0x7fffU);
            ac_has_out = (nxt >= 0x8000U);
        } else {
            uint32_t nxt = ac_t32[((uint32_t)ac_state << ac_shift) | ac_amap[b]];
            next_ac = (int32_t)(nxt & 0x7fffffffU);
            ac_has_out = (nxt >= 0x80000000U);
        }
        if (RAGEL_UNLIKELY(ac_has_out)) {
            if (RAGEL_UNLIKELY(!ac_pure[next_ac])) {
                if (RAGEL_UNLIKELY(ragel_ac_check_yield(prog, data, i, next_ac))) {
                    break;
                }
            }
        }

        // 4. Speculative 4-trie check (cold out-of-line)
        int tries_active = any_trie && (st->in_lead_trim || st->in_line_indent || ((b == '\n' || b == '\r') && any_sol) ||
                         ((uint16_t)(st->raw_soi_state & st->trim_soi_state & st->sol_strict_state & st->sol_indent_state) != RAGEL_DEAD_DFA_STATE));
        ragel_trie_step_res tres;
        if (RAGEL_UNLIKELY(tries_active)) {
            if (RAGEL_UNLIKELY(ragel_tries_precheck(prog, st, b, i, &tres))) {
                break;
            }
        }

        // 5. Speculative ProductDFA check (cold out-of-line)
        ragel_prod_step_res pres;
        if (RAGEL_UNLIKELY(active_prod != 0)) {
            if (RAGEL_UNLIKELY(ragel_prods_precheck(prog, st, active_prod, b, &pres))) {
                break;
            }
        }

        // ==================== COMMIT BYTE i IN C99 ====================

        if (RAGEL_UNLIKELY(st->has_pending_trim) && !ragel_trim_ws_lut[b]) {
            ragel_clear_pending_trim(st, pend_exact_flags, pend_exact_unf, pend_suffix_flags, pend_suffix_unf);
        }

        if (RAGEL_UNLIKELY(tries_active)) {
            uint8_t pre_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;
            ragel_tries_commit(prog, &tres, pre_fence, st, flags16, unf_flags16, pend_exact_flags, pend_exact_unf);
        }

        ac_state = next_ac;
        if (RAGEL_UNLIKELY(ac_has_out)) {
            ragel_ac_commit(
                prog, data, i, n, ac_state, st,
                flags16, unf_flags16, slots128, regs128,
                pend_suffix_flags, pend_suffix_unf,
                cat_hits16, bigram256,
                step_last_to, step_unfenced_to, step_unf_start,
                max_step_reached, max_unfenced_step,
                last_hit_end, last_unfenced_end,
                chain_hits, unfenced_hits, fenced_hits,
                unfenced_span_from, unfenced_span_to
            );
        }

        uint8_t post_fence = (st->ctx & RAGEL_CTX_CODE_FENCE_MASK) != 0;

        if (RAGEL_UNLIKELY(active_prod != 0)) {
            ragel_prods_commit(prog, st, active_prod, &pres, post_fence, flags16, unf_flags16, slots128, regs128);
            active_prod = pres.next_active;
        }

        if (track_only) {
            continue;
        }

        // Trim accumulator (zero extra writes on non-WS run!)
        if (RAGEL_UNLIKELY(ragel_trim_ws_lut[b])) {
            if (st->first_non_ws >= 0) {
                if (b == ' ') st->blanks_seen++;
                else if (b == '\n') st->nl_seen++;
            }
        } else {
            if (RAGEL_UNLIKELY(st->first_non_ws < 0)) {
                st->first_non_ws = i;
                st->first_byte = b;
            } else if (RAGEL_UNLIKELY((st->blanks_seen | st->nl_seen) != 0)) {
                st->blanks_committed += st->blanks_seen;
                st->nl_committed += st->nl_seen;
                st->blanks_seen = 0;
                st->nl_seen = 0;
            }
            st->last_non_ws = i;
            st->last_byte = b;
        }

        // Morphology
        if (collect_morph) {
            freq256[b]++;
            st->raw_byte_mask[b >> 6] |= 1ULL << (b & 63);
            if (has_role_lut) {
                int role = (int)role_lut[b];
                if (i < st->half) head_roles6[role]++;
                else tail_roles6[role]++;
                int32_t pr = st->prev_role;
                if (RAGEL_LIKELY(pr >= 0)) {
                    trans36[pr * 6 + role]++;
                    if (role != pr) st->token_switches++;
                }
                st->prev_role = role;
            }
            if (i > 0 && b == data[i - 1]) st->repeat_adj++;
            if (i >= 2 && ((i >= 3 && b == data[i - 3]) || (b == data[i - 2] && (b == '/' || b == '.')))) st->periodic_adj++;
            if (RAGEL_UNLIKELY(b >= 0x80 || st->utf8_state != 0)) {
                if (st->utf8_state != 12) {
                    st->utf8_state = ragel_utf8_trans[st->utf8_state + ragel_utf8_class[b]];
                }
            }
            uint8_t mb = ragel_morph_lut[b];
            if (RAGEL_LIKELY(mb <= 2)) {
                if (mb != 0 && st->prev_case != 0) {
                    st->alpha_adj++;
                    if (mb != st->prev_case) st->case_flips++;
                }
                st->prev_case = mb;
            } else {
                ragel_morph_bracket_quote(st, mb, b);
            }
        } else if (need_qb) {
            uint8_t mb = ragel_morph_lut[b];
            if (RAGEL_UNLIKELY(mb >= 3)) {
                if (mb == 9) {
                    if (st->cur_quote_byte == 0) st->cur_quote_byte = b;
                    else if (st->cur_quote_byte == b) st->cur_quote_byte = 0;
                } else if (mb == 3 || mb == 5 || mb == 7) {
                    st->cur_bracket_depth++;
                } else {
                    if (st->cur_bracket_depth > 0) st->cur_bracket_depth--;
                }
            }
        }

        // Window 24-byte entropy
        if (RAGEL_UNLIKELY(i == st->next_win_end)) {
            double h = ragel_win24_entropy(data + (i - 23), win24_freq256);
            if (h < st->min_win_entropy) st->min_win_entropy = h;
            if (h > st->max_win_entropy) st->max_win_entropy = h;
            st->has_win_entropy = 1;
            st->next_win_end += st->win_step;
        }

        // 12-d raw sketch
        if (enable_sk) {
            ragel_sketch_push_fast(st, b);
        }

        // Base64 / JWT tracker
        if (enable_b64 && i < dec_limit) {
            if (!(ragel_b64_body_lut[b] && st->b64_cur_start >= 0 && st->b64_cur_pad == 0 &&
                  !st->b64_jwt_active && st->b64_jwt_pos == 0 &&
                  (b != 'e' || i + 2 >= dec_limit || data[i + 1] != 'y' || data[i + 2] != 'J'))) {
                ragel_b64_step(st, b, i, post_fence);
            }
        }

        if (enable_dec && i < dec_limit && b == ' ') {
            st->sd_seen_space = 1;
        }
    }

    st->pos = i;
    st->ac_state = ac_state;
    st->active_prod_mask = active_prod;

    return i;
}
