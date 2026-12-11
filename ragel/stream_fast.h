#ifndef MINIREHS_RAGEL_STREAM_FAST_H
#define MINIREHS_RAGEL_STREAM_FAST_H

#include <stdint.h>
#include <stddef.h>

#define RAGEL_DEAD_DFA_STATE 0xFFFFU
#define RAGEL_MAX_PRODS 64
#define RAGEL_MAX_FLAGS 1024
#define RAGEL_FLAG_WORDS 16
#define RAGEL_PENDING_WORDS 2
#define RAGEL_MAX_SLOTS 128
#define RAGEL_MAX_REGS 128
#define RAGEL_MAX_CATEGORIES 16
#define RAGEL_CTX_CODE_FENCE_MASK 0x0003U
#define RAGEL_STEP_HIST_SLOTS 4
#define RAGEL_DIRTY_CHAIN_WORDS 4

enum {
    RAGEL_AC_YIELD = 0,
    RAGEL_AC_GLUSHKOV_PRECLASS = 1,
    RAGEL_AC_TRIM_SUFFIX = 2,
    RAGEL_AC_PURE_LEAF = 3
};

enum {
    RAGEL_GATE_NONE = 0,
    RAGEL_GATE_TOGGLE = 1,
    RAGEL_GATE_ENTER = 2,
    RAGEL_GATE_EXIT = 3
};

enum {
    RAGEL_GUARD_NONE = 0,
    RAGEL_GUARD_LINE_START = 1,
    RAGEL_GUARD_NEWLINE_START = 2,
    RAGEL_GUARD_EXACT_LINE_START = 3,
    RAGEL_GUARD_PREV_NOT = 4,
    RAGEL_GUARD_NOT_ENTITY_SEMI = 5,
    RAGEL_GUARD_PREV_IN_SET = 6,
    RAGEL_GUARD_NEXT_IN_SET = 7,
    RAGEL_GUARD_PREV_BOUNDARY = 8,
    RAGEL_GUARD_NEXT_BOUNDARY = 9,
    RAGEL_GUARD_NEXT_NOT = 10,
    RAGEL_GUARD_OFFSET_BELOW_REG = 11
};

enum {
    RAGEL_DFA_EFF_NONE = 0,
    RAGEL_DFA_EFF_SET_FLAG = 1,
    RAGEL_DFA_EFF_CLEAR_FLAG = 2,
    RAGEL_DFA_EFF_ADD_SLOT = 3,
    RAGEL_DFA_EFF_SET_SLOT_MAX = 4,
    RAGEL_DFA_EFF_SET_REG = 5,
    RAGEL_DFA_EFF_ADD_REG = 6,
    RAGEL_DFA_EFF_SET_REG_MAX = 7
};

typedef struct {
    uint16_t slot;
    int32_t  delta;
} ragel_c_slot_delta;

typedef struct {
    uint8_t  kind;
    uint8_t  arg_byte;
    uint16_t arg_reg;
    int32_t  arg_limit;
    uint32_t mask_idx;
} ragel_c_guard;

typedef struct {
    uint16_t chain_id;
    uint8_t  step_idx;
    int32_t  max_gap;
} ragel_c_advance_edge;

typedef struct {
    uint32_t step_base;
    uint32_t opt_mask;
    uint8_t  total_steps;
} ragel_c_chain_meta;

typedef struct {
    uint32_t guard_start;
    uint32_t guard_end;
    uint32_t flag_start;
    uint32_t flag_end;
    uint32_t slot_start;
    uint32_t slot_end;
    uint32_t adv_start;
    uint32_t adv_end;
    uint32_t ent_start;
    uint32_t ent_end;
    uint16_t g_flag;
    uint8_t  g_op;
    uint8_t  primary_cat;
} ragel_c_pure_bind;

typedef struct {
    uint8_t  kind;
    uint8_t  case_exact;
    uint8_t  suffix_bit;
    uint16_t lit_len;
    uint32_t raw_off;
    uint32_t bind_start;
    uint32_t bind_end;
    uint32_t pre_mask_idx;
} ragel_c_ac_out;

typedef struct {
    uint8_t  pure_ok;
    uint8_t  exact_trim;
    uint8_t  exact_bit;
    uint8_t  has_flag;
    uint16_t flag;
} ragel_c_trie_out;

typedef struct {
    uint8_t  enabled;
    uint8_t  alpha_shift;
    uint8_t  alpha_map[256];
    uint32_t *trans;
    uint32_t trans_len;
    uint32_t *out_start;
    uint32_t *out_end;
    uint32_t num_states;
    ragel_c_trie_out *out_flat;
    uint32_t out_flat_len;
} ragel_c_trie;

typedef struct {
    uint8_t  op;
    uint16_t id;
    int32_t  val;
} ragel_c_dfa_eff;

typedef struct {
    uint16_t next_state;
    uint8_t  pure_ok;
    uint32_t eff_start;
    uint32_t eff_end;
} ragel_c_dfa_trans_eff;

typedef struct {
    uint8_t  alpha_shift;
    uint16_t dead_state;
    uint8_t  alpha_map[256];
    uint32_t *trans;
    uint32_t trans_len;
    ragel_c_dfa_trans_eff *eff_table;
    uint32_t eff_table_len;
    ragel_c_dfa_eff *effects;
    uint32_t effects_len;
} ragel_c_prod;

// Glushkov starter NFA for read-only bounded dead-filter (eliminates false yields like `;\n!`)
typedef struct {
    uint8_t  nword;
    uint8_t  has_zw;
    uint64_t chain_tgt[8];
    uint64_t exc_mask[8];
    uint64_t last_any[8];
    uint64_t *reach_flat;   // 256 * nword
    uint64_t *exc_flw;      // (64*nword) * nword (or npos * nword)
    uint32_t exc_flw_rows;
} ragel_c_glushkov;

typedef struct {
    uint16_t g_idx;         // index into prog->glushkovs
    uint8_t  can_accept1;
    uint8_t  has_zw;
    uint64_t init_bits[8];
    uint64_t next_valid[4];
} ragel_c_starter;

typedef struct {
    uint8_t  ac_use32;
    uint8_t  ac_alpha_shift;
    uint8_t  has_on_any_byte;
    uint8_t  num_prods;
    uint8_t  any_trie_enabled;
    uint8_t  any_sol_trie;
    uint8_t  ac_alpha_map[256];
    uint16_t *ac_trans16;
    uint32_t *ac_trans32;
    uint32_t *ac_out_start;
    uint32_t *ac_out_end;
    uint8_t  *ac_state_pure;
    uint32_t ac_num_states;
    ragel_c_ac_out *ac_out_flat;
    uint32_t ac_out_flat_len;

    ragel_c_pure_bind *pure_binds;
    uint32_t pure_binds_len;
    ragel_c_guard *guards;
    uint32_t guards_len;
    uint16_t *flag_pool;
    uint32_t flag_pool_len;
    ragel_c_slot_delta *slot_pool;
    uint32_t slot_pool_len;
    uint64_t *mask_pool;
    uint32_t mask_pool_len;
    uint8_t  *raw_bytes_pool;
    uint32_t raw_bytes_pool_len;

    ragel_c_chain_meta *chains;
    uint32_t num_chains;
    uint16_t *entry_pool;
    uint32_t entry_pool_len;
    ragel_c_advance_edge *adv_pool;
    uint32_t adv_pool_len;

    uint64_t starter_mask[4];
    uint64_t starter_accept1_mask[4];
    uint64_t starter_union_next[256][4];
    uint32_t starter_start[256];
    uint32_t starter_end[256];
    ragel_c_starter *starter_flat;
    uint32_t starter_flat_len;
    ragel_c_glushkov *glushkovs;
    uint32_t glushkovs_len;

    ragel_c_trie raw_soi;
    ragel_c_trie trim_soi;
    ragel_c_trie sol_strict;
    ragel_c_trie sol_indent;
    ragel_c_prod prods[RAGEL_MAX_PRODS];
} ragel_c_prog;

typedef struct {
    int32_t pos;
    int32_t scan_limit;
    int32_t n;
    int32_t half;
    int32_t dec_limit;
    int32_t win_step;
    int32_t next_win_end;

    uint8_t  track_only;
    uint8_t  collect_morph;
    uint8_t  has_role_lut;
    uint8_t  need_quote_bracket;
    uint8_t  enable_sketch12;
    uint8_t  enable_b64;
    uint8_t  enable_inline_decode;
    uint8_t  sd_seen_space;
    uint16_t ctx;
    uint16_t total_fence_toggles;

    // 1st-order Category & 2nd-order Bigram state
    uint8_t  has_prev_cat;
    uint8_t  prev_cat;
    int32_t  prev_cat_from;
    uint16_t dirty_cat_mask;
    uint16_t dirty_bigram_row;

    // Trim accumulator
    int32_t first_non_ws;
    int32_t last_non_ws;
    uint8_t first_byte;
    uint8_t last_byte;
    int32_t blanks_seen;
    int32_t blanks_committed;
    int32_t nl_seen;
    int32_t nl_committed;

    // Morphology & syntax counters
    int32_t prev_role;
    uint8_t prev_case;
    uint8_t utf8_state;
    uint8_t cur_quote_byte;
    int32_t cur_bracket_depth;
    int32_t round_depth;
    int32_t sq_depth;
    int32_t curly_depth;
    int32_t bracket_imb;
    int32_t raw_max_nest;
    int32_t repeat_adj;
    int32_t periodic_adj;
    int32_t token_switches;
    int32_t case_flips;
    int32_t alpha_adj;

    uint8_t has_win_entropy;
    double  min_win_entropy;
    double  max_win_entropy;

    // 12-d raw sketch
    int32_t  sk_cnt;
    uint8_t  sk_b0;
    uint8_t  sk_b1;
    uint64_t sk_g3;
    float    sk_acc[12];

    // Base64 / JWT tracker
    int32_t b64_jwt_pos;
    int32_t b64_jwt_start;
    int32_t b64_jwt_end;
    uint8_t b64_jwt_matched;
    uint8_t b64_jwt_active;
    uint8_t b64_jwt_in_fence;
    int32_t b64_cur_start;
    int32_t b64_cur_pad;
    uint8_t b64_cur_in_fence;
    int32_t b64_best_from;
    int32_t b64_best_to;
    uint8_t b64_best_in_fence;

    // Dirty masks & pending trim flag
    uint8_t  has_pending_trim;
    uint32_t dirty_flag_words;
    uint64_t dirty_slot_mask[2];
    uint64_t dirty_reg_mask[2];
    uint64_t dirty_chain_mask[RAGEL_DIRTY_CHAIN_WORDS];
    uint64_t raw_byte_mask[4];

    // Automaton states
    int32_t  ac_state;
    uint16_t raw_soi_state;
    uint16_t trim_soi_state;
    uint8_t  in_lead_trim;
    int32_t  trim_start_idx;
    uint16_t sol_strict_state;
    int32_t  sol_strict_start;
    uint16_t sol_indent_state;
    int32_t  sol_indent_start;
    uint8_t  in_line_indent;
    uint64_t active_prod_mask;
    uint16_t prod_states[RAGEL_MAX_PRODS];
} ragel_c_scan_state;

int ragel_c_init_tables(int dummy);
void ragel_c_set_win24_lut(double log2_24, const double *clog2c25);
ragel_c_prog *ragel_c_prog_alloc(void);
void ragel_c_prog_free(ragel_c_prog *p);

int ragel_c_prog_set_ac16(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint16_t *trans, uint32_t trans_len);
int ragel_c_prog_set_ac32(ragel_c_prog *p, uint8_t shift, const uint8_t *alpha_map, const uint32_t *trans, uint32_t trans_len);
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
);
int ragel_c_prog_set_chains(
    ragel_c_prog *p,
    const ragel_c_chain_meta *chains, uint32_t num_chains,
    const uint16_t *entries, uint32_t entries_len,
    const ragel_c_advance_edge *advs, uint32_t advs_len
);
void ragel_c_prog_set_starters(ragel_c_prog *p, const uint64_t *mask4, const uint64_t *accept1_4, const uint64_t *union_next_1024);
int ragel_c_prog_set_starter_nfas(
    ragel_c_prog *p,
    const uint32_t *starter_start256, const uint32_t *starter_end256,
    const ragel_c_starter *starter_flat, uint32_t starter_flat_len,
    uint32_t num_glushkovs
);
int ragel_c_prog_set_glushkov(
    ragel_c_prog *p, uint32_t g_idx, uint8_t nword, uint8_t has_zw,
    const uint64_t *chain_tgt8, const uint64_t *exc_mask8, const uint64_t *last_any8,
    const uint64_t *reach_flat, uint32_t reach_len,
    const uint64_t *exc_flw, uint32_t exc_flw_rows
);
int ragel_c_prog_set_trie(
    ragel_c_prog *p, int which, uint8_t shift, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const uint32_t *out_start, const uint32_t *out_end, uint32_t num_states,
    const ragel_c_trie_out *out_flat, uint32_t out_flat_len
);
int ragel_c_prog_add_prod(
    ragel_c_prog *p, uint8_t shift, uint16_t dead_state, const uint8_t *alpha_map,
    const uint32_t *trans, uint32_t trans_len,
    const ragel_c_dfa_trans_eff *eff_table, uint32_t eff_table_len,
    const ragel_c_dfa_eff *effects, uint32_t effects_len
);

int32_t ragel_scan_raw_fast(
    const ragel_c_prog *prog,
    const uint8_t *data,
    const uint8_t *role_lut,
    ragel_c_scan_state *st,
    uint32_t *freq256,
    int64_t *head_roles6,
    int64_t *tail_roles6,
    int64_t *trans36,
    uint8_t *win24_freq256,
    uint64_t *flags16,
    uint64_t *unf_flags16,
    int32_t *slots128,
    int32_t *regs128,
    uint64_t *pend_exact_flags,
    uint64_t *pend_exact_unf,
    uint64_t *pend_suffix_flags,
    uint64_t *pend_suffix_unf,
    uint16_t *cat_hits16,
    uint16_t *bigram256,
    int32_t *step_last_to,
    int32_t *step_unfenced_to,
    int32_t *step_unf_start,
    uint8_t *max_step_reached,
    uint8_t *max_unfenced_step,
    int32_t *last_hit_end,
    int32_t *last_unfenced_end,
    uint16_t *chain_hits,
    uint16_t *unfenced_hits,
    uint16_t *fenced_hits,
    int32_t *unfenced_span_from,
    int32_t *unfenced_span_to
);

#endif
