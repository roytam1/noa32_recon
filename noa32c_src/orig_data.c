/* Original static data tables referenced by the reconstructed program.
   This replaces the former monolithic orig_rdata_raw/orig_data_raw
   byte images with named strings and typed tables. Unused CRT,
   import-table and translated Japanese message bytes are omitted;
   load_orig_data() places these blocks at their mapped addresses
   before init_orig_image() relocates pointers. */
#include "compat.h"

/* 50000180, 96 bytes -- scancode-to-ASCII map (' !"#$%&\'()=~|QWERTYUIOP`{ASDFGHJKL+*}ZXCVBNM<>?_1234567890-^\\qwertyuiop@[asdfghjkl;:]zxcvbnm,./\\') */
static const char orig_keyboard_map[] =
    " !\"#$%&'()=~|QWERTYUIOP`{ASDFGHJKL+*}ZXCVBNM<>?_1234567890-^\\qwertyuiop@[asdfghjkl;:]zxcvbnm,./\\";

/* 500001e0, 36 dwords -- off_4231E4 off_4231FC off_42320C off_423224 off_423234 off_423244 off_423260 */
static const unsigned int orig_data_500001e0[] = {
    0x00000000u, 0x00403ED0u, 0x00404E20u, 0x00404E30u, 0x00404E70u, 0x00403750u, 0x00407F30u, 0x00401D20u,
    0x00408960u, 0x00408970u, 0x00408990u, 0x00403ED0u, 0x00408960u, 0x00408970u, 0x00408990u, 0x00403750u,
    0x00407F30u, 0x00402BC0u, 0x00409750u, 0x00409760u, 0x004097A0u, 0x00403EF0u, 0x00409750u, 0x00409760u,
    0x004097A0u, 0x00403EB0u, 0x00409750u, 0x00409760u, 0x004097A0u, 0x00000000u, 0x00000000u, 0x408F4000u,
    0x00402BC0u, 0x00409750u, 0x00409760u, 0x004097A0u
};

/* 50000270, 4 ints -- ERISA_PROB_BASE::m_nShiftCount */
static const int orig_context_shift_counts[] = {
    1, 3, 4, 5
};

/* 50000280, 4 ints -- ERISA_PROB_BASE::m_nNewProbLimit */
static const int orig_new_context_limits[] = {
    1, 8, 16, 32
};

/* 50000290, 62 dwords -- off_423294 off_4232E8 off_423300 off_423318 off_423378 */
static const unsigned int orig_data_50000290[] = {
    0x00427878u, 0x00404E00u, 0x00404B10u, 0x00404B20u, 0x00404B60u, 0x00427888u, 0x00427890u, 0xFFFFFFFFu,
    0x7C00FFFFu, 0x78000000u, 0xF8000001u, 0x00000000u, 0x58001384u, 0x28000000u, 0x28000000u, 0x0042789Cu,
    0x004278B0u, 0x00000000u, 0x00000000u, 0x3FE00000u, 0x00000000u, 0x00000000u, 0x00407F50u, 0x00404EA0u,
    0x00404EB0u, 0x00404EF0u, 0x00407EE0u, 0x00407F30u, 0x00407F50u, 0x00408960u, 0x00408970u, 0x00408990u,
    0x00407EE0u, 0x00407F30u, 0x00407E90u, 0x00406430u, 0x00406440u, 0x00406480u, 0x00407EE0u, 0x00407F30u,
    0x00406900u, 0x00406AA0u, 0x00406B00u, 0x00406BC0u, 0x00406C30u, 0x00406C60u, 0x00406CD0u, 0x00406D00u,
    0x00406D30u, 0x00406E80u, 0x00406F40u, 0x00407000u, 0x004070D0u, 0x004072A0u, 0x00407490u, 0x00407620u,
    0x00000000u, 0x3FF00000u, 0x00407EB0u, 0x00407750u, 0x00407760u, 0x004077A0u
};

/* 50000684, 151 dwords -- dword_423694 dword_4236AC dword_4236BC off_4236CC off_4236E0 off_423724 off_423758 off_423790 ... */
static const unsigned int orig_data_50000684[] = {
    0x004278C0u, 0x00427DF0u, 0x00427E04u, 0x02000400u, 0x03000100u, 0x03001100u, 0x03001200u, 0xFFFFFFFFu,
    0x00427F1Cu, 0x00427F24u, 0x00000000u, 0x80000010u, 0x40000000u, 0xC0000010u, 0x00000000u, 0x80000010u,
    0x40000000u, 0xC0000010u, 0x00427FA8u, 0x00427FBCu, 0x00427FDCu, 0x00427FFCu, 0x00428018u, 0x0040DCC0u,
    0x00409B10u, 0x00409B20u, 0x00409B60u, 0x00409D80u, 0x0040A190u, 0x0040A1E0u, 0x0040A240u, 0x0040A250u,
    0x0040A2F0u, 0x0040A310u, 0x00409F80u, 0x0040A110u, 0x0040E310u, 0x00409750u, 0x00409760u, 0x004097A0u,
    0x0040DCE0u, 0x0040AFC0u, 0x0040AFD0u, 0x0040B010u, 0x00409D80u, 0x0040A190u, 0x0040A1E0u, 0x0040A240u,
    0x0040A250u, 0x0040A2F0u, 0x0040A310u, 0x00409F80u, 0x0040A110u, 0x0040DD00u, 0x0040B900u, 0x0040B910u,
    0x0040B950u, 0x0040CB60u, 0x0040CB80u, 0x0040CC40u, 0x0040CCF0u, 0x0040CD70u, 0x0040CDA0u, 0x0040A310u,
    0x0040BB80u, 0x0040BB90u, 0x0040CB50u, 0x0040DDF0u, 0x00409750u, 0x00409760u, 0x004097A0u, 0x0040E3D0u,
    0x00409750u, 0x00409760u, 0x004097A0u, 0x00428318u, 0x00428328u, 0x00428334u, 0x00428340u, 0x00428354u,
    0x0040F900u, 0x0040E570u, 0x0040E580u, 0x0040E5C0u, 0x00418935u, 0x00418935u, 0x00418935u, 0x00418935u,
    0x00418935u, 0x00418935u, 0x0040E750u, 0x0040F920u, 0x0040E5F0u, 0x0040E600u, 0x0040E640u, 0x0040EA40u,
    0x0040EB00u, 0x0040EB40u, 0x0040EB80u, 0x0040EBB0u, 0x0040EBE0u, 0x0040EC10u, 0x0040F940u, 0x0040E670u,
    0x0040E680u, 0x0040E6C0u, 0x0040EEC0u, 0x0040EF20u, 0x0040EF70u, 0x0040EFF0u, 0x0040F000u, 0x0040F080u,
    0x0040F090u, 0x0040F960u, 0x0040F0A0u, 0x0040F0B0u, 0x0040F100u, 0x0040F210u, 0x0040F270u, 0x0040F280u,
    0x0040F290u, 0x0040F2A0u, 0x0040F2F0u, 0x0040E750u, 0x0040F9A0u, 0x0040F9B0u, 0x0040F9C0u, 0x0040F9D0u,
    0x0040F980u, 0x0040F300u, 0x0040F310u, 0x0040F350u, 0x0040F550u, 0x0040F5C0u, 0x0040F6D0u, 0x0040F830u,
    0x0040F840u, 0x0040F8E0u, 0x0040F8F0u, 0x0040F9F0u, 0x00409750u, 0x00409760u, 0x004097A0u, 0x5444261Eu,
    0x400921FBu, 0x3F000000u, 0x00000000u, 0x00000000u, 0x40100000u, 0x00000000u, 0x3FD00000u
};

/* 500008e0, 512 bytes -- gamma code lookup table */
static const unsigned char orig_gamma_code_lookup[] = {
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04,
    0x08, 0x06, 0x08, 0x06, 0x08, 0x06, 0x08, 0x06, 0x10, 0x08, 0xFF, 0xFF, 0x11, 0x08, 0xFF, 0xFF,
    0x09, 0x06, 0x09, 0x06, 0x09, 0x06, 0x09, 0x06, 0x12, 0x08, 0xFF, 0xFF, 0x13, 0x08, 0xFF, 0xFF,
    0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04,
    0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04, 0x05, 0x04,
    0x0A, 0x06, 0x0A, 0x06, 0x0A, 0x06, 0x0A, 0x06, 0x14, 0x08, 0xFF, 0xFF, 0x15, 0x08, 0xFF, 0xFF,
    0x0B, 0x06, 0x0B, 0x06, 0x0B, 0x06, 0x0B, 0x06, 0x16, 0x08, 0xFF, 0xFF, 0x17, 0x08, 0xFF, 0xFF,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02, 0x03, 0x02,
    0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04,
    0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04, 0x06, 0x04,
    0x0C, 0x06, 0x0C, 0x06, 0x0C, 0x06, 0x0C, 0x06, 0x18, 0x08, 0xFF, 0xFF, 0x19, 0x08, 0xFF, 0xFF,
    0x0D, 0x06, 0x0D, 0x06, 0x0D, 0x06, 0x0D, 0x06, 0x1A, 0x08, 0xFF, 0xFF, 0x1B, 0x08, 0xFF, 0xFF,
    0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04,
    0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04, 0x07, 0x04,
    0x0E, 0x06, 0x0E, 0x06, 0x0E, 0x06, 0x0E, 0x06, 0x1C, 0x08, 0xFF, 0xFF, 0x1D, 0x08, 0xFF, 0xFF,
    0x0F, 0x06, 0x0F, 0x06, 0x0F, 0x06, 0x0F, 0x06, 0x1E, 0x08, 0xFF, 0xFF, 0x1F, 0x08, 0xFF, 0xFF
};

/* 50000ae0, 13 dwords -- off_423AE4 off_423AFC */
static const unsigned int orig_data_50000ae0[] = {
    0x004283A0u, 0x00411860u, 0x004106C0u, 0x004106D0u, 0x00410710u, 0x004108D0u, 0x004283F0u, 0x00412EB0u,
    0x00411880u, 0x00411890u, 0x004118D0u, 0x00411A90u, 0x00428440u
};

/* 50000b14, 54 words -- UTF-16 escape/code tables */
static const unsigned short orig_wchar_escape_tables[] = {
    0x003C, 0x003E, 0x0022, 0x0026, 0x0020, 0x0000, 0x006E, 0x0072, 0x0074, 0x0076, 0x0062, 0x0066,
    0x003F, 0x005C, 0x0022, 0x0027, 0x0000, 0x0000, 0x000A, 0x000D, 0x0009, 0x000B, 0x0008, 0x000C,
    0x003F, 0x005C, 0x0022, 0x0027, 0x0000, 0x0000, 0x006E, 0x0072, 0x0074, 0x005C, 0x0000, 0x0000,
    0x000A, 0x000D, 0x0009, 0x005C, 0x0000, 0x0000, 0x003C, 0x003E, 0x0022, 0x0026, 0x0020, 0x0000,
    0x003C, 0x003E, 0x0022, 0x0026, 0x0020, 0x0000
};

/* 50000b80, 65 bytes -- base64 alphabet ('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') */
static const char orig_base64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* 50000bc4, 155 bytes -- off_423BC4 off_423BD4 off_423BE4 off_423BF4 off_423C08 */
static const unsigned char orig_data_50000bc4[] = {
    0xD0, 0x75, 0x41, 0x00, 0xD0, 0x2E, 0x41, 0x00, 0xE0, 0x2E, 0x41, 0x00, 0x20, 0x2F, 0x41, 0x00,
    0x30, 0x80, 0x41, 0x00, 0x50, 0x97, 0x40, 0x00, 0x60, 0x97, 0x40, 0x00, 0xA0, 0x97, 0x40, 0x00,
    0x00, 0x7F, 0x41, 0x00, 0x50, 0x97, 0x40, 0x00, 0x60, 0x97, 0x40, 0x00, 0xA0, 0x97, 0x40, 0x00,
    0x20, 0x7F, 0x41, 0x00, 0x50, 0x97, 0x40, 0x00, 0x60, 0x97, 0x40, 0x00, 0xA0, 0x97, 0x40, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x78, 0x41, 0x00, 0x30, 0x64, 0x40, 0x00, 0x40, 0x64, 0x40, 0x00,
    0x80, 0x64, 0x40, 0x00, 0xE0, 0x7E, 0x40, 0x00, 0x30, 0x7F, 0x40, 0x00, 0x00, 0x69, 0x40, 0x00,
    0xA0, 0x6A, 0x40, 0x00, 0x00, 0x6B, 0x40, 0x00, 0xC0, 0x6B, 0x40, 0x00, 0x30, 0x6C, 0x40, 0x00,
    0x60, 0x6C, 0x40, 0x00, 0xD0, 0x6C, 0x40, 0x00, 0x90, 0x31, 0x41, 0x00, 0xF0, 0x31, 0x41, 0x00,
    0x80, 0x6E, 0x40, 0x00, 0x40, 0x6F, 0x40, 0x00, 0x00, 0x70, 0x40, 0x00, 0xD0, 0x70, 0x40, 0x00,
    0xA0, 0x72, 0x40, 0x00, 0x90, 0x74, 0x40, 0x00, 0x20, 0x76, 0x40
};

/* 50004508, 2 bytes -- byte_427508 ('?') */
static const char orig_str_50004508[] =
    "?";

/* 5000450c, 5 bytes -- byte_42750C ('time') */
static const char orig_str_5000450c[] =
    "time";

/* 50004514, 11 bytes -- byte_427514 ('erisa_bshf') */
static const char orig_str_50004514[] =
    "erisa_bshf";

/* 50004520, 5 bytes -- byte_427520 ('bshf') */
static const char orig_str_50004520[] =
    "bshf";

/* 50004528, 6 bytes -- byte_427528 ('erisa') */
static const char orig_str_50004528[] =
    "erisa";

/* 50004530, 4 bytes -- aRaw_1 ('raw') */
static const char orig_str_50004530[] =
    "raw";

/* 50004534, 2 bytes -- aD ('d') */
static const char orig_str_50004534[] =
    "d";

/* 50004538, 2 bytes -- asc_427538 ('l') */
static const char orig_str_50004538[] =
    "l";

/* 5000453c, 3 bytes -- aGp ('gp') */
static const char orig_str_5000453c[] =
    "gp";

/* 50004540, 5 bytes -- aPass ('pass') */
static const char orig_str_50004540[] =
    "pass";

/* 50004548, 2 bytes -- aR ('r') */
static const char orig_str_50004548[] =
    "r";

/* 5000454c, 2 bytes -- asc_42754C ('x') */
static const char orig_str_5000454c[] =
    "x";

/* 50004550, 2 bytes -- aP ('p') */
static const char orig_str_50004550[] =
    "p";

/* 500045f4, 3 bytes -- asc_4275F4 (':\\') */
static const char orig_str_500045f4[] =
    ":\\";

/* 500045f8, 2 bytes -- byte_4275F8,byte_4275F9 ('\\') */
static const char orig_str_500045f8[] =
    "\\";

/* 5000467c, 5 bytes -- asc_42767C ('\\*.*') */
static const char orig_str_5000467c[] =
    "\\*.*";

/* 50004684, 3 bytes -- asc_427684 ('..') */
static const char orig_str_50004684[] =
    "..";

/* 50004688, 2 bytes -- asc_427688 ('.') */
static const char orig_str_50004688[] =
    ".";

/* 50004878, 14 bytes -- aEribshfbuffer,ptr@50000290 ('ERIBshfBuffer') */
static const char orig_str_50004878[] =
    "ERIBshfBuffer";

/* 50004888, 8 bytes -- aEstring,ptr@500002a4 ('EString') */
static const char orig_str_50004888[] =
    "EString";

/* 50004890, 12 bytes -- aEwidestring,ptr@500002a8 ('EWideString') */
static const char orig_str_50004890[] =
    "EWideString";

/* 5000489c, 18 bytes -- aEstreamwidestr,ptr@500002cc ('EStreamWideString') */
static const char orig_str_5000489c[] =
    "EStreamWideString";

/* 500048b0, 14 bytes -- aEstreambuffer,ptr@500002d0 ('EStreamBuffer') */
static const char orig_str_500048b0[] =
    "EStreamBuffer";

/* 500048c0, 10 bytes -- aEslobject,ptr@50000684 ('ESLObject') */
static const char orig_str_500048c0[] =
    "ESLObject";

/* 500049a8, 45 dwords -- dword_4279A8 off_4279AC dword_4279B0 off_427A40 */
static const unsigned int orig_data_500049a8[] = {
    0xC0000005u, 0x00427BB8u, 0x80000002u, 0x00427BCCu, 0xC000008Cu, 0x00427BE0u, 0xC000008Du, 0x00427BF0u,
    0xC000008Eu, 0x00427C10u, 0xC000008Fu, 0x00427C24u, 0xC0000090u, 0x00427C34u, 0xC0000091u, 0x00427C4Cu,
    0xC0000092u, 0x00427C64u, 0xC0000093u, 0x00427C80u, 0xC0000094u, 0x00427C98u, 0xC0000095u, 0x00427CA8u,
    0xC0000096u, 0x00427CBCu, 0xC0000006u, 0x00427CCCu, 0xC000001Du, 0x00427CD8u, 0xC00000FDu, 0x00427CE8u,
    0xC0000026u, 0x00427D04u, 0x80000001u, 0x00427D20u, 0xFFFFFFFFu, 0x00427D30u, 0x00427B64u, 0x00427B70u,
    0x00427B7Cu, 0x00427B88u, 0x00427B94u, 0x00427BA0u, 0x00427BACu
};

/* 50004a8c, 23 bytes -- aErrorLogFileLo ('error log file (*.log)') */
static const char orig_str_50004a8c[] =
    "error log file (*.log)";

/* 50004aa3, 5 bytes */
static const unsigned char orig_data_50004aa3[] = {
    0x2A, 0x2E, 0x6C, 0x6F, 0x67
};

/* 50004ac0, 4 bytes -- unk_427AC0 ('log') */
static const char orig_str_50004ac0[] =
    "log";

/* 50004ad8, 10 bytes -- aEip0000h ('EIP+0000H') */
static const char orig_str_50004ad8[] =
    "EIP+0000H";

/* 50004af8, 10 bytes -- aEsp0000h ('ESP+0000H') */
static const char orig_str_50004af8[] =
    "ESP+0000H";

/* 50004b64, 10 bytes -- ptr@50004a40 ('EAX+0000H') */
static const char orig_str_50004b64[] =
    "EAX+0000H";

/* 50004b70, 10 bytes -- ptr@50004a44 ('EBX+0000H') */
static const char orig_str_50004b70[] =
    "EBX+0000H";

/* 50004b7c, 10 bytes -- ptr@50004a48 ('ECX+0000H') */
static const char orig_str_50004b7c[] =
    "ECX+0000H";

/* 50004b88, 10 bytes -- ptr@50004a4c ('EDX+0000H') */
static const char orig_str_50004b88[] =
    "EDX+0000H";

/* 50004b94, 10 bytes -- ptr@50004a50 ('ESI+0000H') */
static const char orig_str_50004b94[] =
    "ESI+0000H";

/* 50004ba0, 10 bytes -- ptr@50004a54 ('EDI+0000H') */
static const char orig_str_50004ba0[] =
    "EDI+0000H";

/* 50004bac, 10 bytes -- ptr@50004a58 ('EBP+0000H') */
static const char orig_str_50004bac[] =
    "EBP+0000H";

/* 50004d3c, 7 dwords */
static const unsigned int orig_data_50004d3c[] = {
    0x20733925u, 0x0000203Au, 0x58383025u, 0x203A2048u, 0x00000000u, 0x58323025u, 0x00000020u
};

/* 50004d58, 5 bytes -- asc_427D58 ('    ') */
static const char orig_str_50004d58[] =
    "    ";

/* 50004d60, 4 bytes -- asc_427D60 */
static const char orig_str_50004d60[] =
    " \r\n";

/* 50004d64, 5 bytes -- asc_427D64 */
static const char orig_str_50004d64[] =
    "\r\n\r\n";

/* 50004dcc, 9 dwords */
static const unsigned int orig_data_50004dcc[] = {
    0x636F6C62u, 0x3025206Bu, 0x20485838u, 0x20642528u, 0x65747962u, 0x3A202973u, 0x00000000u, 0x32302520u,
    0x00000058u
};

/* 50004df0, 10 bytes -- aEptrarray,ptr@50000688 ('EPtrArray') */
static const char orig_str_50004df0[] =
    "EPtrArray";

/* 50004dfa, 5 words -- dword_427DFC dword_427E00 */
static const unsigned short orig_data_50004dfa[] = {
    0x0000, 0x6E45, 0x6974, 0x1A73, 0x0000
};

/* 50004e04, 8 bytes -- aEmcfile,ptr@5000068c ('EMCFile') */
static const char orig_str_50004e04[] =
    "EMCFile";

/* 50004e0c, 6 UTF-16 units -- ptr@50004eec ('title') */
static const unsigned short orig_str_50004e0c[] = {
    0x0074, 0x0069, 0x0074, 0x006C, 0x0065, 0x0000
};

/* 50004e18, 13 UTF-16 units -- ptr@50004ef0 ('vocal-player') */
static const unsigned short orig_str_50004e18[] = {
    0x0076, 0x006F, 0x0063, 0x0061, 0x006C, 0x002D, 0x0070, 0x006C, 0x0061, 0x0079, 0x0065, 0x0072,
    0x0000
};

/* 50004e34, 9 UTF-16 units -- ptr@50004ef4 ('composer') */
static const unsigned short orig_str_50004e34[] = {
    0x0063, 0x006F, 0x006D, 0x0070, 0x006F, 0x0073, 0x0065, 0x0072, 0x0000
};

/* 50004e48, 9 UTF-16 units -- ptr@50004ef8 ('arranger') */
static const unsigned short orig_str_50004e48[] = {
    0x0061, 0x0072, 0x0072, 0x0061, 0x006E, 0x0067, 0x0065, 0x0072, 0x0000
};

/* 50004e5c, 7 UTF-16 units -- ptr@50004efc ('source') */
static const unsigned short orig_str_50004e5c[] = {
    0x0073, 0x006F, 0x0075, 0x0072, 0x0063, 0x0065, 0x0000
};

/* 50004e6c, 6 UTF-16 units -- ptr@50004f00 ('track') */
static const unsigned short orig_str_50004e6c[] = {
    0x0074, 0x0072, 0x0061, 0x0063, 0x006B, 0x0000
};

/* 50004e78, 13 UTF-16 units -- ptr@50004f04 ('release-date') */
static const unsigned short orig_str_50004e78[] = {
    0x0072, 0x0065, 0x006C, 0x0065, 0x0061, 0x0073, 0x0065, 0x002D, 0x0064, 0x0061, 0x0074, 0x0065,
    0x0000
};

/* 50004e94, 6 UTF-16 units -- ptr@50004f08 ('genre') */
static const unsigned short orig_str_50004e94[] = {
    0x0067, 0x0065, 0x006E, 0x0072, 0x0065, 0x0000
};

/* 50004ea0, 13 UTF-16 units -- ptr@50004f0c ('rewind-point') */
static const unsigned short orig_str_50004ea0[] = {
    0x0072, 0x0065, 0x0077, 0x0069, 0x006E, 0x0064, 0x002D, 0x0070, 0x006F, 0x0069, 0x006E, 0x0074,
    0x0000
};

/* 50004ebc, 9 UTF-16 units -- ptr@50004f10 ('hot-spot') */
static const unsigned short orig_str_50004ebc[] = {
    0x0068, 0x006F, 0x0074, 0x002D, 0x0073, 0x0070, 0x006F, 0x0074, 0x0000
};

/* 50004ed0, 8 UTF-16 units -- ptr@50004f14 ('comment') */
static const unsigned short orig_str_50004ed0[] = {
    0x0063, 0x006F, 0x006D, 0x006D, 0x0065, 0x006E, 0x0074, 0x0000
};

/* 50004ee0, 6 UTF-16 units -- ptr@50004f18 ('words') */
static const unsigned short orig_str_50004ee0[] = {
    0x0077, 0x006F, 0x0072, 0x0064, 0x0073, 0x0000
};

/* 50004eec, 12 dwords -- off_427EEC */
static const unsigned int orig_data_50004eec[] = {
    0x00427E0Cu, 0x00427E18u, 0x00427E34u, 0x00427E48u, 0x00427E5Cu, 0x00427E6Cu, 0x00427E78u, 0x00427E94u,
    0x00427EA0u, 0x00427EBCu, 0x00427ED0u, 0x00427EE0u
};

/* 50004f1c, 8 bytes -- aErifile,ptr@500006a4 ('ERIFile') */
static const char orig_str_50004f1c[] =
    "ERIFile";

/* 50004f24, 13 bytes -- aErisaarchive,ptr@500006a8 ('ERISAArchive') */
static const char orig_str_50004f24[] =
    "ERISAArchive";

/* 50004fa8, 19 bytes -- ptr@500006cc ('ERISA-Archive file') */
static const char orig_str_50004fa8[] =
    "ERISA-Archive file";

/* 50004fbc, 30 bytes -- ptr@500006d0 ('Entis Rasterized Image format') */
static const char orig_str_50004fbc[] =
    "Entis Rasterized Image format";

/* 50004fdc, 30 bytes -- ptr@500006d4 ('EGL-3D surface attribute file') */
static const char orig_str_50004fdc[] =
    "EGL-3D surface attribute file";

/* 50004ffc, 25 bytes -- ptr@500006d8 ('EGL-3D model object file') */
static const char orig_str_50004ffc[] =
    "EGL-3D model object file";

/* 50005018, 19 bytes -- ptr@500006dc ('undefined EMC file') */
static const char orig_str_50005018[] =
    "undefined EMC file";

/* 5000502c, 8 UTF-16 units -- aComment ('comment') */
static const unsigned short orig_str_5000502c[] = {
    0x0063, 0x006F, 0x006D, 0x006D, 0x0065, 0x006E, 0x0074, 0x0000
};

/* 5000503c, 2 dwords -- word_42803C */
static const unsigned int orig_data_5000503c[] = {
    0x000A000Du, 0x00000000u
};

/* 50005044, 3 UTF-16 units -- asc_428044 */
static const unsigned short orig_str_50005044[] = {
    0x000D, 0x000A, 0x0000
};

/* 5000504c, 3 UTF-16 units -- asc_42804C */
static const unsigned short orig_str_5000504c[] = {
    0x000D, 0x000A, 0x0000
};

/* 50005054, 3 UTF-16 units -- asc_428054 */
static const unsigned short orig_str_50005054[] = {
    0x000D, 0x000A, 0x0000
};

/* 5000505c, 2 UTF-16 units -- asc_42805C ('/') */
static const unsigned short orig_str_5000505c[] = {
    0x002F, 0x0000
};

/* 50005060, 2 UTF-16 units -- asc_428060 ('/') */
static const unsigned short orig_str_50005060[] = {
    0x002F, 0x0000
};

/* 50005064, 2 UTF-16 units -- asc_428064 (',') */
static const unsigned short orig_str_50005064[] = {
    0x002C, 0x0000
};

/* 50005068, 9 bytes -- aHeader ('Header  ') */
static const char orig_str_50005068[] =
    "Header  ";

/* 50005074, 9 bytes -- aFilehdr ('FileHdr ') */
static const char orig_str_50005074[] =
    "FileHdr ";

/* 500050d0, 17 dwords -- dword_4280D0 dword_4280D4 dword_4280DC dword_4280E0 dword_4280E8 dword_4280EC dword_4280F4 dword_4280F8 ... */
static const unsigned int orig_data_500050d0[] = {
    0x76657250u, 0x666E4977u, 0x00000000u, 0x67616D49u, 0x666E4965u, 0x00000000u, 0x6E756F53u, 0x666E4964u,
    0x00000000u, 0x75716553u, 0x65636E65u, 0x00000000u, 0x72797063u, 0x74686769u, 0x00000000u, 0x63736564u,
    0x74706972u
};

/* 50005140, 9 bytes -- aStream ('Stream  ') */
static const char orig_str_50005140[] =
    "Stream  ";

/* 5000514c, 5 dwords -- dword_42814C dword_428150 dword_428158 dword_42815C */
static const unsigned int orig_data_5000514c[] = {
    0x67616D49u, 0x6D724665u, 0x00000000u, 0x656C6150u, 0x20657474u
};

/* 50005164, 9 bytes -- aFiledata ('filedata') */
static const char orig_str_50005164[] =
    "filedata";

/* 50005170, 9 bytes -- aFiledata_0 ('filedata') */
static const char orig_str_50005170[] =
    "filedata";

/* 5000517c, 9 bytes -- aDirentry ('DirEntry') */
static const char orig_str_5000517c[] =
    "DirEntry";

/* 50005188, 27 bytes -- dword_428188 dword_42818C off_428194 */
static const unsigned char orig_data_50005188[] = {
    0x44, 0x69, 0x72, 0x45, 0x6E, 0x74, 0x72, 0x79, 0x00, 0x00, 0x00, 0x00, 0x04, 0x82, 0x42, 0x00,
    0x0C, 0x82, 0x42, 0x00, 0x24, 0x82, 0x42, 0x00, 0x3C, 0x82, 0x42
};

/* 500051a4, 5 UTF-16 units -- aFile ('file') */
static const unsigned short orig_str_500051a4[] = {
    0x0066, 0x0069, 0x006C, 0x0065, 0x0000
};

/* 500051b0, 5 UTF-16 units -- aName ('name') */
static const unsigned short orig_str_500051b0[] = {
    0x006E, 0x0061, 0x006D, 0x0065, 0x0000
};

/* 500051bc, 9 UTF-16 units -- aEncoding ('encoding') */
static const unsigned short orig_str_500051bc[] = {
    0x0065, 0x006E, 0x0063, 0x006F, 0x0064, 0x0069, 0x006E, 0x0067, 0x0000
};

/* 500051d0, 9 UTF-16 units -- aPassword ('password') */
static const unsigned short orig_str_500051d0[] = {
    0x0070, 0x0061, 0x0073, 0x0073, 0x0077, 0x006F, 0x0072, 0x0064, 0x0000
};

/* 500051e4, 10 UTF-16 units -- aDirectory ('directory') */
static const unsigned short orig_str_500051e4[] = {
    0x0064, 0x0069, 0x0072, 0x0065, 0x0063, 0x0074, 0x006F, 0x0072, 0x0079, 0x0000
};

/* 500051f8, 5 UTF-16 units -- aName_0 ('name') */
static const unsigned short orig_str_500051f8[] = {
    0x006E, 0x0061, 0x006D, 0x0065, 0x0000
};

/* 50005204, 4 UTF-16 units -- ptr@50005194 ('raw') */
static const unsigned short orig_str_50005204[] = {
    0x0072, 0x0061, 0x0077, 0x0000
};

/* 5000520c, 11 UTF-16 units -- ptr@50005198 ('erisa_code') */
static const unsigned short orig_str_5000520c[] = {
    0x0065, 0x0072, 0x0069, 0x0073, 0x0061, 0x005F, 0x0063, 0x006F, 0x0064, 0x0065, 0x0000
};

/* 50005224, 11 UTF-16 units -- ptr@5000519c ('bshf_crypt') */
static const unsigned short orig_str_50005224[] = {
    0x0062, 0x0073, 0x0068, 0x0066, 0x005F, 0x0063, 0x0072, 0x0079, 0x0070, 0x0074, 0x0000
};

/* 5000523c, 12 UTF-16 units -- ptr@500051a0 ('erisa_crypt') */
static const unsigned short orig_str_5000523c[] = {
    0x0065, 0x0072, 0x0069, 0x0073, 0x0061, 0x005F, 0x0063, 0x0072, 0x0079, 0x0070, 0x0074, 0x0000
};

/* 50005254, 4 dwords -- off_428254 */
static const unsigned int orig_data_50005254[] = {
    0x004282C4u, 0x004282CCu, 0x004282E4u, 0x004282FCu
};

/* 50005264, 10 UTF-16 units -- aDirectory_0 ('directory') */
static const unsigned short orig_str_50005264[] = {
    0x0064, 0x0069, 0x0072, 0x0065, 0x0063, 0x0074, 0x006F, 0x0072, 0x0079, 0x0000
};

/* 50005278, 5 UTF-16 units -- aName_1 ('name') */
static const unsigned short orig_str_50005278[] = {
    0x006E, 0x0061, 0x006D, 0x0065, 0x0000
};

/* 50005284, 5 UTF-16 units -- aFile_0 ('file') */
static const unsigned short orig_str_50005284[] = {
    0x0066, 0x0069, 0x006C, 0x0065, 0x0000
};

/* 50005290, 5 UTF-16 units -- aName_2 ('name') */
static const unsigned short orig_str_50005290[] = {
    0x006E, 0x0061, 0x006D, 0x0065, 0x0000
};

/* 5000529c, 9 UTF-16 units -- aEncoding_0 ('encoding') */
static const unsigned short orig_str_5000529c[] = {
    0x0065, 0x006E, 0x0063, 0x006F, 0x0064, 0x0069, 0x006E, 0x0067, 0x0000
};

/* 500052b0, 9 UTF-16 units -- aPassword_0 ('password') */
static const unsigned short orig_str_500052b0[] = {
    0x0070, 0x0061, 0x0073, 0x0073, 0x0077, 0x006F, 0x0072, 0x0064, 0x0000
};

/* 500052c4, 4 UTF-16 units -- ptr@50005254 ('raw') */
static const unsigned short orig_str_500052c4[] = {
    0x0072, 0x0061, 0x0077, 0x0000
};

/* 500052cc, 11 UTF-16 units -- ptr@50005258 ('erisa_code') */
static const unsigned short orig_str_500052cc[] = {
    0x0065, 0x0072, 0x0069, 0x0073, 0x0061, 0x005F, 0x0063, 0x006F, 0x0064, 0x0065, 0x0000
};

/* 500052e4, 11 UTF-16 units -- ptr@5000525c ('bshf_crypt') */
static const unsigned short orig_str_500052e4[] = {
    0x0062, 0x0073, 0x0068, 0x0066, 0x005F, 0x0063, 0x0072, 0x0079, 0x0070, 0x0074, 0x0000
};

/* 500052fc, 12 UTF-16 units -- ptr@50005260 ('erisa_crypt') */
static const unsigned short orig_str_500052fc[] = {
    0x0065, 0x0072, 0x0069, 0x0073, 0x0061, 0x005F, 0x0063, 0x0072, 0x0079, 0x0070, 0x0074, 0x0000
};

/* 50005314, 2 UTF-16 units -- asc_428314 ('\\') */
static const unsigned short orig_str_50005314[] = {
    0x005C, 0x0000
};

/* 50005318, 14 bytes -- aEslfileobject,ptr@500007b0 ('ESLFileObject') */
static const char orig_str_50005318[] =
    "ESLFileObject";

/* 50005328, 9 bytes -- aErawfile,ptr@500007b4 ('ERawFile') */
static const char orig_str_50005328[] =
    "ERawFile";

/* 50005334, 12 bytes -- aEmemoryfile,ptr@500007b8 ('EMemoryFile') */
static const char orig_str_50005334[] =
    "EMemoryFile";

/* 50005340, 18 bytes -- aEstreamfilebuf,ptr@500007bc ('EStreamFileBuffer') */
static const char orig_str_50005340[] =
    "EStreamFileBuffer";

/* 50005354, 16 bytes -- aEsyncstreamfil,ptr@500007c0 ('ESyncStreamFile') */
static const char orig_str_50005354[] =
    "ESyncStreamFile";

/* 50005364, 15 dwords -- dword_42836C */
static const unsigned int orig_data_50005364[] = {
    0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x0042E9ACu, 0x0042E99Cu, 0x0042E9B4u, 0x0042DB58u,
    0x0042DAD8u, 0x0042D9D8u, 0x0042E798u, 0x0042E398u, 0x0042DB98u, 0x0042E9D8u, 0x0042B9D0u
};

/* 500053a0, 19 bytes -- aErisadecodecon,ptr@50000ae0 ('ERISADecodeContext') */
static const char orig_str_500053a0[] =
    "ERISADecodeContext";

/* 500053ee, 2 bytes -- byte_4283EE (' ') */
static const char orig_str_500053ee[] =
    " ";

/* 500053f0, 19 bytes -- aErisaencodecon,ptr@50000af8 ('ERISAEncodeContext') */
static const char orig_str_500053f0[] =
    "ERISAEncodeContext";

/* 5000543e, 2 bytes -- byte_42843E (' ') */
static const char orig_str_5000543e[] =
    " ";

/* 50005440, 13 bytes -- aEdescription,ptr@50000b10 ('EDescription') */
static const char orig_str_50005440[] =
    "EDescription";

/* 50005450, 10 bytes -- ptr@50005470 ('Shift_JIS') */
static const char orig_str_50005450[] =
    "Shift_JIS";

/* 5000545c, 6 bytes -- ptr@50005474 ('utf-8') */
static const char orig_str_5000545c[] =
    "utf-8";

/* 50005464, 12 bytes -- ptr@50005478 ('iso-2022-jp') */
static const char orig_str_50005464[] =
    "iso-2022-jp";

/* 50005470, 11 dwords -- off_428480 word_428498 */
static const unsigned int orig_data_50005470[] = {
    0x00428450u, 0x0042845Cu, 0x00428464u, 0x00000000u, 0x004286BCu, 0x004286C4u, 0x004286CCu, 0x004286D8u,
    0x004286E0u, 0x00000000u, 0x0000002Fu
};

/* 500054d4, 3 UTF-16 units -- asc_4284D4 ('?!') */
static const unsigned short orig_str_500054d4[] = {
    0x003F, 0x0021, 0x0000
};

/* 500054dc, 2 UTF-16 units -- asc_4284DC ('>') */
static const unsigned short orig_str_500054dc[] = {
    0x003E, 0x0000
};

/* 500054e0, 3 UTF-16 units -- asc_4284E0 ('/>') */
static const unsigned short orig_str_500054e0[] = {
    0x002F, 0x003E, 0x0000
};

/* 500054e8, 2 UTF-16 units -- asc_4284E8 ('=') */
static const unsigned short orig_str_500054e8[] = {
    0x003D, 0x0000
};

/* 500054ec, 2 UTF-16 units -- asc_4284EC ('"') */
static const unsigned short orig_str_500054ec[] = {
    0x0022, 0x0000
};

/* 500054f0, 2 UTF-16 units -- asc_4284F0 ('>') */
static const unsigned short orig_str_500054f0[] = {
    0x003E, 0x0000
};

/* 50005560, 2 dwords -- word_428560 word_428564 */
static const unsigned int orig_data_50005560[] = {
    0x0000003Eu, 0x00000023u
};

/* 500055a4, 2 dwords -- word_4285A4 */
static const unsigned int orig_data_500055a4[] = {
    0x00230026u, 0x00000000u
};

/* 500055ac, 2 bytes -- unk_4285AC (';') */
static const char orig_str_500055ac[] =
    ";";

/* 500055f0, 2 dwords -- word_4285F0 */
static const unsigned int orig_data_500055f0[] = {
    0x0000003Bu, 0x00000000u
};

/* 50005682, 3 words -- word_428684 */
static const unsigned short orig_data_50005682[] = {
    0x0000, 0x003E, 0x0000
};

/* 500056bc, 3 UTF-16 units -- ptr@50005480 ('lt') */
static const unsigned short orig_str_500056bc[] = {
    0x006C, 0x0074, 0x0000
};

/* 500056c4, 3 UTF-16 units -- ptr@50005484 ('gt') */
static const unsigned short orig_str_500056c4[] = {
    0x0067, 0x0074, 0x0000
};

/* 500056cc, 5 UTF-16 units -- ptr@50005488 ('quot') */
static const unsigned short orig_str_500056cc[] = {
    0x0071, 0x0075, 0x006F, 0x0074, 0x0000
};

/* 500056d8, 4 UTF-16 units -- ptr@5000548c ('amp') */
static const unsigned short orig_str_500056d8[] = {
    0x0061, 0x006D, 0x0070, 0x0000
};

/* 500056e0, 5 UTF-16 units -- ptr@50005490 ('nbsp') */
static const unsigned short orig_str_500056e0[] = {
    0x006E, 0x0062, 0x0073, 0x0070, 0x0000
};

/* 500056ec, 3 bytes -- asc_4286EC */
static const char orig_str_500056ec[] =
    "\r\n";

/* 500056f0, 2 bytes -- asc_4286F0 ('<') */
static const char orig_str_500056f0[] =
    "<";

/* 500056f4, 2 bytes -- asc_4286F4 (' ') */
static const char orig_str_500056f4[] =
    " ";

/* 500056f8, 3 UTF-16 units -- asc_4286F8 ('="') */
static const unsigned short orig_str_500056f8[] = {
    0x003D, 0x0022, 0x0000
};

/* 50005700, 2 UTF-16 units -- asc_428700 ('"') */
static const unsigned short orig_str_50005700[] = {
    0x0022, 0x0000
};

/* 50005704, 5 dwords -- word_428704 word_428710 */
static const unsigned int orig_data_50005704[] = {
    0x003E002Fu, 0x000A000Du, 0x00000000u, 0x000D003Eu, 0x0000000Au
};

/* 50005718, 3 UTF-16 units -- asc_428718 ('</') */
static const unsigned short orig_str_50005718[] = {
    0x003C, 0x002F, 0x0000
};

/* 50005720, 4 UTF-16 units -- asc_428720 */
static const unsigned short orig_str_50005720[] = {
    0x003E, 0x000D, 0x000A, 0x0000
};

/* 50005758, 4 bytes -- byte_428758,byte_428759 */
static const char orig_str_50005758[] =
    "\033$B";

/* 5000575c, 4 bytes -- byte_42875C,byte_42875D */
static const char orig_str_5000575c[] =
    "\033(B";

/* 50005790, 27 bytes -- word_428790 off_428798 */
static const unsigned char orig_data_50005790[] = {
    0x5C, 0x00, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0xB0, 0x87, 0x42, 0x00, 0xB8, 0x87, 0x42, 0x00,
    0xC0, 0x87, 0x42, 0x00, 0xCC, 0x87, 0x42, 0x00, 0xD4, 0x87, 0x42
};

/* 500057b0, 3 UTF-16 units -- ptr@50005798 ('lt') */
static const unsigned short orig_str_500057b0[] = {
    0x006C, 0x0074, 0x0000
};

/* 500057b8, 3 UTF-16 units -- ptr@5000579c ('gt') */
static const unsigned short orig_str_500057b8[] = {
    0x0067, 0x0074, 0x0000
};

/* 500057c0, 5 UTF-16 units -- ptr@500057a0 ('quot') */
static const unsigned short orig_str_500057c0[] = {
    0x0071, 0x0075, 0x006F, 0x0074, 0x0000
};

/* 500057cc, 4 UTF-16 units -- ptr@500057a4 ('amp') */
static const unsigned short orig_str_500057cc[] = {
    0x0061, 0x006D, 0x0070, 0x0000
};

/* 500057d4, 5 UTF-16 units -- ptr@500057a8 ('nbsp') */
static const unsigned short orig_str_500057d4[] = {
    0x006E, 0x0062, 0x0073, 0x0070, 0x0000
};

/* 500057de, 13 words -- off_4287E0 */
static const unsigned short orig_data_500057de[] = {
    0x0000, 0x880C, 0x0042, 0x8818, 0x0042, 0x8824, 0x0042, 0x8834, 0x0042, 0x8840, 0x0042, 0x0000,
    0x0000
};

/* 500057f8, 3 UTF-16 units -- asc_4287F8 ('&#') */
static const unsigned short orig_str_500057f8[] = {
    0x0026, 0x0023, 0x0000
};

/* 50005800, 2 UTF-16 units -- asc_428800 (';') */
static const unsigned short orig_str_50005800[] = {
    0x003B, 0x0000
};

/* 50005804, 2 dwords -- word_428804 */
static const unsigned int orig_data_50005804[] = {
    0x000A000Du, 0x00000000u
};

/* 5000580c, 5 UTF-16 units -- ptr@500057e0 ('&lt;') */
static const unsigned short orig_str_5000580c[] = {
    0x0026, 0x006C, 0x0074, 0x003B, 0x0000
};

/* 50005818, 5 UTF-16 units -- ptr@500057e4 ('&gt;') */
static const unsigned short orig_str_50005818[] = {
    0x0026, 0x0067, 0x0074, 0x003B, 0x0000
};

/* 50005824, 7 UTF-16 units -- ptr@500057e8 ('&quot;') */
static const unsigned short orig_str_50005824[] = {
    0x0026, 0x0071, 0x0075, 0x006F, 0x0074, 0x003B, 0x0000
};

/* 50005834, 6 UTF-16 units -- ptr@500057ec ('&amp;') */
static const unsigned short orig_str_50005834[] = {
    0x0026, 0x0061, 0x006D, 0x0070, 0x003B, 0x0000
};

/* 50005840, 7 UTF-16 units -- ptr@500057f0 ('&nbsp;') */
static const unsigned short orig_str_50005840[] = {
    0x0026, 0x006E, 0x0062, 0x0073, 0x0070, 0x003B, 0x0000
};

struct orig_data_block {
    unsigned int addr;
    const void *data;
    unsigned int size;
};

static const struct orig_data_block orig_data_blocks[] = {
    { 0x50000180u, orig_keyboard_map, 96 },
    { 0x500001E0u, orig_data_500001e0, 144 },
    { 0x50000270u, orig_context_shift_counts, 16 },
    { 0x50000280u, orig_new_context_limits, 16 },
    { 0x50000290u, orig_data_50000290, 248 },
    { 0x50000684u, orig_data_50000684, 604 },
    { 0x500008E0u, orig_gamma_code_lookup, 512 },
    { 0x50000AE0u, orig_data_50000ae0, 52 },
    { 0x50000B14u, orig_wchar_escape_tables, 108 },
    { 0x50000B80u, orig_base64_alphabet, 65 },
    { 0x50000BC4u, orig_data_50000bc4, 155 },
    { 0x50004508u, orig_str_50004508, 2 },
    { 0x5000450Cu, orig_str_5000450c, 5 },
    { 0x50004514u, orig_str_50004514, 11 },
    { 0x50004520u, orig_str_50004520, 5 },
    { 0x50004528u, orig_str_50004528, 6 },
    { 0x50004530u, orig_str_50004530, 4 },
    { 0x50004534u, orig_str_50004534, 2 },
    { 0x50004538u, orig_str_50004538, 2 },
    { 0x5000453Cu, orig_str_5000453c, 3 },
    { 0x50004540u, orig_str_50004540, 5 },
    { 0x50004548u, orig_str_50004548, 2 },
    { 0x5000454Cu, orig_str_5000454c, 2 },
    { 0x50004550u, orig_str_50004550, 2 },
    { 0x500045F4u, orig_str_500045f4, 3 },
    { 0x500045F8u, orig_str_500045f8, 2 },
    { 0x5000467Cu, orig_str_5000467c, 5 },
    { 0x50004684u, orig_str_50004684, 3 },
    { 0x50004688u, orig_str_50004688, 2 },
    { 0x50004878u, orig_str_50004878, 14 },
    { 0x50004888u, orig_str_50004888, 8 },
    { 0x50004890u, orig_str_50004890, 12 },
    { 0x5000489Cu, orig_str_5000489c, 18 },
    { 0x500048B0u, orig_str_500048b0, 14 },
    { 0x500048C0u, orig_str_500048c0, 10 },
    { 0x500049A8u, orig_data_500049a8, 180 },
    { 0x50004A8Cu, orig_str_50004a8c, 23 },
    { 0x50004AA3u, orig_data_50004aa3, 5 },
    { 0x50004AC0u, orig_str_50004ac0, 4 },
    { 0x50004AD8u, orig_str_50004ad8, 10 },
    { 0x50004AF8u, orig_str_50004af8, 10 },
    { 0x50004B64u, orig_str_50004b64, 10 },
    { 0x50004B70u, orig_str_50004b70, 10 },
    { 0x50004B7Cu, orig_str_50004b7c, 10 },
    { 0x50004B88u, orig_str_50004b88, 10 },
    { 0x50004B94u, orig_str_50004b94, 10 },
    { 0x50004BA0u, orig_str_50004ba0, 10 },
    { 0x50004BACu, orig_str_50004bac, 10 },
    { 0x50004D3Cu, orig_data_50004d3c, 28 },
    { 0x50004D58u, orig_str_50004d58, 5 },
    { 0x50004D60u, orig_str_50004d60, 4 },
    { 0x50004D64u, orig_str_50004d64, 5 },
    { 0x50004DCCu, orig_data_50004dcc, 36 },
    { 0x50004DF0u, orig_str_50004df0, 10 },
    { 0x50004DFAu, orig_data_50004dfa, 10 },
    { 0x50004E04u, orig_str_50004e04, 8 },
    { 0x50004E0Cu, orig_str_50004e0c, 12 },
    { 0x50004E18u, orig_str_50004e18, 26 },
    { 0x50004E34u, orig_str_50004e34, 18 },
    { 0x50004E48u, orig_str_50004e48, 18 },
    { 0x50004E5Cu, orig_str_50004e5c, 14 },
    { 0x50004E6Cu, orig_str_50004e6c, 12 },
    { 0x50004E78u, orig_str_50004e78, 26 },
    { 0x50004E94u, orig_str_50004e94, 12 },
    { 0x50004EA0u, orig_str_50004ea0, 26 },
    { 0x50004EBCu, orig_str_50004ebc, 18 },
    { 0x50004ED0u, orig_str_50004ed0, 16 },
    { 0x50004EE0u, orig_str_50004ee0, 12 },
    { 0x50004EECu, orig_data_50004eec, 48 },
    { 0x50004F1Cu, orig_str_50004f1c, 8 },
    { 0x50004F24u, orig_str_50004f24, 13 },
    { 0x50004FA8u, orig_str_50004fa8, 19 },
    { 0x50004FBCu, orig_str_50004fbc, 30 },
    { 0x50004FDCu, orig_str_50004fdc, 30 },
    { 0x50004FFCu, orig_str_50004ffc, 25 },
    { 0x50005018u, orig_str_50005018, 19 },
    { 0x5000502Cu, orig_str_5000502c, 16 },
    { 0x5000503Cu, orig_data_5000503c, 8 },
    { 0x50005044u, orig_str_50005044, 6 },
    { 0x5000504Cu, orig_str_5000504c, 6 },
    { 0x50005054u, orig_str_50005054, 6 },
    { 0x5000505Cu, orig_str_5000505c, 4 },
    { 0x50005060u, orig_str_50005060, 4 },
    { 0x50005064u, orig_str_50005064, 4 },
    { 0x50005068u, orig_str_50005068, 9 },
    { 0x50005074u, orig_str_50005074, 9 },
    { 0x500050D0u, orig_data_500050d0, 68 },
    { 0x50005140u, orig_str_50005140, 9 },
    { 0x5000514Cu, orig_data_5000514c, 20 },
    { 0x50005164u, orig_str_50005164, 9 },
    { 0x50005170u, orig_str_50005170, 9 },
    { 0x5000517Cu, orig_str_5000517c, 9 },
    { 0x50005188u, orig_data_50005188, 27 },
    { 0x500051A4u, orig_str_500051a4, 10 },
    { 0x500051B0u, orig_str_500051b0, 10 },
    { 0x500051BCu, orig_str_500051bc, 18 },
    { 0x500051D0u, orig_str_500051d0, 18 },
    { 0x500051E4u, orig_str_500051e4, 20 },
    { 0x500051F8u, orig_str_500051f8, 10 },
    { 0x50005204u, orig_str_50005204, 8 },
    { 0x5000520Cu, orig_str_5000520c, 22 },
    { 0x50005224u, orig_str_50005224, 22 },
    { 0x5000523Cu, orig_str_5000523c, 24 },
    { 0x50005254u, orig_data_50005254, 16 },
    { 0x50005264u, orig_str_50005264, 20 },
    { 0x50005278u, orig_str_50005278, 10 },
    { 0x50005284u, orig_str_50005284, 10 },
    { 0x50005290u, orig_str_50005290, 10 },
    { 0x5000529Cu, orig_str_5000529c, 18 },
    { 0x500052B0u, orig_str_500052b0, 18 },
    { 0x500052C4u, orig_str_500052c4, 8 },
    { 0x500052CCu, orig_str_500052cc, 22 },
    { 0x500052E4u, orig_str_500052e4, 22 },
    { 0x500052FCu, orig_str_500052fc, 24 },
    { 0x50005314u, orig_str_50005314, 4 },
    { 0x50005318u, orig_str_50005318, 14 },
    { 0x50005328u, orig_str_50005328, 9 },
    { 0x50005334u, orig_str_50005334, 12 },
    { 0x50005340u, orig_str_50005340, 18 },
    { 0x50005354u, orig_str_50005354, 16 },
    { 0x50005364u, orig_data_50005364, 60 },
    { 0x500053A0u, orig_str_500053a0, 19 },
    { 0x500053EEu, orig_str_500053ee, 2 },
    { 0x500053F0u, orig_str_500053f0, 19 },
    { 0x5000543Eu, orig_str_5000543e, 2 },
    { 0x50005440u, orig_str_50005440, 13 },
    { 0x50005450u, orig_str_50005450, 10 },
    { 0x5000545Cu, orig_str_5000545c, 6 },
    { 0x50005464u, orig_str_50005464, 12 },
    { 0x50005470u, orig_data_50005470, 44 },
    { 0x500054D4u, orig_str_500054d4, 6 },
    { 0x500054DCu, orig_str_500054dc, 4 },
    { 0x500054E0u, orig_str_500054e0, 6 },
    { 0x500054E8u, orig_str_500054e8, 4 },
    { 0x500054ECu, orig_str_500054ec, 4 },
    { 0x500054F0u, orig_str_500054f0, 4 },
    { 0x50005560u, orig_data_50005560, 8 },
    { 0x500055A4u, orig_data_500055a4, 8 },
    { 0x500055ACu, orig_str_500055ac, 2 },
    { 0x500055F0u, orig_data_500055f0, 8 },
    { 0x50005682u, orig_data_50005682, 6 },
    { 0x500056BCu, orig_str_500056bc, 6 },
    { 0x500056C4u, orig_str_500056c4, 6 },
    { 0x500056CCu, orig_str_500056cc, 10 },
    { 0x500056D8u, orig_str_500056d8, 8 },
    { 0x500056E0u, orig_str_500056e0, 10 },
    { 0x500056ECu, orig_str_500056ec, 3 },
    { 0x500056F0u, orig_str_500056f0, 2 },
    { 0x500056F4u, orig_str_500056f4, 2 },
    { 0x500056F8u, orig_str_500056f8, 6 },
    { 0x50005700u, orig_str_50005700, 4 },
    { 0x50005704u, orig_data_50005704, 20 },
    { 0x50005718u, orig_str_50005718, 6 },
    { 0x50005720u, orig_str_50005720, 8 },
    { 0x50005758u, orig_str_50005758, 4 },
    { 0x5000575Cu, orig_str_5000575c, 4 },
    { 0x50005790u, orig_data_50005790, 27 },
    { 0x500057B0u, orig_str_500057b0, 6 },
    { 0x500057B8u, orig_str_500057b8, 6 },
    { 0x500057C0u, orig_str_500057c0, 10 },
    { 0x500057CCu, orig_str_500057cc, 8 },
    { 0x500057D4u, orig_str_500057d4, 10 },
    { 0x500057DEu, orig_data_500057de, 26 },
    { 0x500057F8u, orig_str_500057f8, 6 },
    { 0x50005800u, orig_str_50005800, 4 },
    { 0x50005804u, orig_data_50005804, 8 },
    { 0x5000580Cu, orig_str_5000580c, 10 },
    { 0x50005818u, orig_str_50005818, 10 },
    { 0x50005824u, orig_str_50005824, 14 },
    { 0x50005834u, orig_str_50005834, 12 },
    { 0x50005840u, orig_str_50005840, 14 },
};

void load_orig_data(void)
{
    unsigned int i;
    for (i = 0; i < sizeof(orig_data_blocks) / sizeof(orig_data_blocks[0]); ++i)
        memcpy((void *)(unsigned long)orig_data_blocks[i].addr,
               orig_data_blocks[i].data, orig_data_blocks[i].size);
}
