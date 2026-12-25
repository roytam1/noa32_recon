/* English translations of the original Japanese user-visible messages.
   The strings are copied into a fixed low-address buffer at startup, and
   the corresponding global macros point there. Archive-format data and
   internal identifiers remain untouched. */
#ifndef ENGLISH_MESSAGES_H
#define ENGLISH_MESSAGES_H

#define ENGLISH_MESSAGE_BASE 0x52000000u
#define ENGLISH_MESSAGE_SIZE 0x00080000u
#define ENGLISH_MESSAGE_ADDR(n) (ENGLISH_MESSAGE_BASE + (unsigned int)(n) * 0x1000u)

#define EN_MSG_BANNER_ADDR                    ENGLISH_MESSAGE_ADDR(0)
#define EN_MSG_HELP_ADDR                      ENGLISH_MESSAGE_ADDR(1)
#define EN_MSG_INPUT_FILENAME_ADDR            ENGLISH_MESSAGE_ADDR(2)
#define EN_MSG_OUTPUT_FILENAME_ADDR           ENGLISH_MESSAGE_ADDR(3)
#define EN_MSG_INVALID_USAGE_ADDR             ENGLISH_MESSAGE_ADDR(4)
#define EN_MSG_FILE_LIST_WRITE_FAIL_ADDR      ENGLISH_MESSAGE_ADDR(5)
#define EN_MSG_ARCHIVE_HEADER_WRITE_FAIL_ADDR ENGLISH_MESSAGE_ADDR(6)
#define EN_MSG_READ_FILE_FAIL_ADDR            ENGLISH_MESSAGE_ADDR(7)
#define EN_MSG_OPEN_FILE_FAIL_ADDR            ENGLISH_MESSAGE_ADDR(8)
#define EN_MSG_ARCHIVE_OPEN_FAIL_ADDR         ENGLISH_MESSAGE_ADDR(9)
#define EN_MSG_LIST_READ_FAIL_ADDR            ENGLISH_MESSAGE_ADDR(10)
#define EN_MSG_FILE_OPEN_FAIL_ADDR            ENGLISH_MESSAGE_ADDR(11)
#define EN_MSG_FILE_OP_INTERRUPTED_ADDR       ENGLISH_MESSAGE_ADDR(12)
#define EN_MSG_ADD_ENTRY_FAIL_ADDR            ENGLISH_MESSAGE_ADDR(13)
#define EN_MSG_CREATE_DIR_FAIL_ADDR           ENGLISH_MESSAGE_ADDR(14)
#define EN_MSG_WRITE_DONE_TIME_ADDR           ENGLISH_MESSAGE_ADDR(15)
#define EN_MSG_WRITE_DONE_BYTES_ADDR          ENGLISH_MESSAGE_ADDR(16)
#define EN_MSG_WRITE_IN_PROGRESS_ADDR         ENGLISH_MESSAGE_ADDR(17)
#define EN_MSG_PASSWORD_INCORRECT_ADDR        ENGLISH_MESSAGE_ADDR(18)
#define EN_MSG_FILE_CORRUPT_ADDR              ENGLISH_MESSAGE_ADDR(19)
#define EN_MSG_FILE_WRITE_INTERRUPTED_ADDR    ENGLISH_MESSAGE_ADDR(20)
#define EN_MSG_FILE_OPEN_FAIL_NL_ADDR         ENGLISH_MESSAGE_ADDR(21)
#define EN_MSG_SUBDIR_OPEN_FAIL_ADDR          ENGLISH_MESSAGE_ADDR(22)
#define EN_MSG_WRITE_IN_PROGRESS2_ADDR        ENGLISH_MESSAGE_ADDR(23)
#define EN_MSG_EXCEPTION_CAPTION_ADDR         ENGLISH_MESSAGE_ADDR(24)
#define EN_MSG_SAVE_LOG_TITLE_ADDR            ENGLISH_MESSAGE_ADDR(25)
#define EN_MSG_CODE_DUMP_ADDR                 ENGLISH_MESSAGE_ADDR(26)
#define EN_MSG_STACK_DUMP_ADDR                ENGLISH_MESSAGE_ADDR(27)
#define EN_MSG_DATA_DUMP_ADDR                 ENGLISH_MESSAGE_ADDR(28)
#define EN_MSG_LOG_SAVED_PROMPT_ADDR          ENGLISH_MESSAGE_ADDR(29)
#define EN_MSG_OUTPUT_STRING_ADDR             ENGLISH_MESSAGE_ADDR(30)
#define EN_MSG_MEMORY_LIMIT_ADDR              ENGLISH_MESSAGE_ADDR(31)
#define EN_MSG_FILE_HEADER_WRITE_FAIL_ADDR    ENGLISH_MESSAGE_ADDR(32)
#define EN_MSG_FILE_HEADER_READ_FAIL_ADDR     ENGLISH_MESSAGE_ADDR(33)
#define EN_MSG_INVALID_FILE_HEADER_ADDR       ENGLISH_MESSAGE_ADDR(34)
#define EN_MSG_BREAKPOINT_EXCEPTION_ADDR      ENGLISH_MESSAGE_ADDR(35)
#define EN_MSG_PROGRAM_EXCEPTION_ADDR         ENGLISH_MESSAGE_ADDR(36)
#define EN_MSG_EXCEPTION_LOG_ADDR             ENGLISH_MESSAGE_ADDR(37)
#define EN_MSG_ERI_HEADER_READ_FAIL_ADDR      ENGLISH_MESSAGE_ADDR(38)
#define EN_MSG_ERI_VERSION_INVALID_ADDR       ENGLISH_MESSAGE_ADDR(39)
#define EN_MSG_IMAGE_HEADER_NOT_FOUND_ADDR    ENGLISH_MESSAGE_ADDR(40)
#define EN_MSG_WARN_READNEXTDATA_ADDR         ENGLISH_MESSAGE_ADDR(41)
#define EN_MSG_WARN_WRITENEXTDATA_ADDR        ENGLISH_MESSAGE_ADDR(42)
#define EN_MSG_XML_ERR_CLOSING_TAG_ADDR       ENGLISH_MESSAGE_ADDR(43)
#define EN_MSG_XML_ERR_SLASH_ADDR             ENGLISH_MESSAGE_ADDR(44)
#define EN_MSG_XML_ERR_ATTR_ADDR              ENGLISH_MESSAGE_ADDR(45)
#define EN_MSG_XML_ERR_CHARCODE_ADDR          ENGLISH_MESSAGE_ADDR(46)
#define EN_MSG_XML_ERR_SEMICOLON_ADDR         ENGLISH_MESSAGE_ADDR(47)
#define EN_MSG_XML_ERR_SPECIAL_CHAR_ADDR      ENGLISH_MESSAGE_ADDR(48)
#define EN_MSG_XML_ERR_AMP_ADDR               ENGLISH_MESSAGE_ADDR(49)
#define EN_MSG_XML_ERR_MISSING_BRACKET_ADDR   ENGLISH_MESSAGE_ADDR(50)
#define EN_MSG_INVALID_ENCODING_1_ADDR        ENGLISH_MESSAGE_ADDR(51)
#define EN_MSG_INVALID_ENCODING_2_ADDR        ENGLISH_MESSAGE_ADDR(52)
#define EN_MSG_EXC_PAGE_ACCESS_ADDR           ENGLISH_MESSAGE_ADDR(53)
#define EN_MSG_EXC_ALIGNMENT_ADDR             ENGLISH_MESSAGE_ADDR(54)
#define EN_MSG_EXC_ARRAY_BOUNDS_ADDR          ENGLISH_MESSAGE_ADDR(55)
#define EN_MSG_EXC_FPU_DENORMAL_ADDR          ENGLISH_MESSAGE_ADDR(56)
#define EN_MSG_EXC_FPU_ZERO_DIV_ADDR          ENGLISH_MESSAGE_ADDR(57)
#define EN_MSG_EXC_FPU_PRECISION_ADDR         ENGLISH_MESSAGE_ADDR(58)
#define EN_MSG_EXC_FPU_INVALID_OPERAND_ADDR   ENGLISH_MESSAGE_ADDR(59)
#define EN_MSG_EXC_FPU_OVERFLOW_ADDR          ENGLISH_MESSAGE_ADDR(60)
#define EN_MSG_EXC_FPU_STACK_CHECK_ADDR       ENGLISH_MESSAGE_ADDR(61)
#define EN_MSG_EXC_FPU_UNDERFLOW_ADDR         ENGLISH_MESSAGE_ADDR(62)
#define EN_MSG_EXC_ZERO_DIV_ADDR              ENGLISH_MESSAGE_ADDR(63)
#define EN_MSG_EXC_OVERFLOW_ADDR              ENGLISH_MESSAGE_ADDR(64)
#define EN_MSG_EXC_PRIVILEGED_INSTR_ADDR      ENGLISH_MESSAGE_ADDR(65)
#define EN_MSG_EXC_PAGE_ADDR                  ENGLISH_MESSAGE_ADDR(66)
#define EN_MSG_EXC_INVALID_INSTR_ADDR         ENGLISH_MESSAGE_ADDR(67)
#define EN_MSG_EXC_STACK_OVERFLOW_ADDR        ENGLISH_MESSAGE_ADDR(68)
#define EN_MSG_EXC_INVALID_DISPOSITION_ADDR   ENGLISH_MESSAGE_ADDR(69)
#define EN_MSG_EXC_GUARD_PAGE_ADDR            ENGLISH_MESSAGE_ADDR(70)
#define EN_MSG_EXC_INVALID_EXCEPTION_ADDR     ENGLISH_MESSAGE_ADDR(71)

#define EN_MSG_BANNER_TEXT \
    "Noa Archiver version 1.0c\n" \
    "Copyright (c) 2002-2003 Leshade Entis, Entis-soft. All rights reserved.\n\n"

#define EN_MSG_HELP_TEXT \
    "Usage : noa32c [options] [<source-file>] <destination>\n" \
    "\n" \
    "options;\n" \
    "\t/p               : Create an archive\n" \
    "\t/x               : Extract an archive\n" \
    "\t/r               : Do not automatically disable compression\n" \
    "\t/pass <password> : Set a password\n" \
    "\t/gp              : Automatically generate a password when archiving\n" \
    "\t/l <list-file>   : Specify a list file\n" \
    "\t/d               : Archive subdirectories as well\n" \
    "\t/raw             : Archive as raw data\n" \
    "\t/erisa           : Compress and archive\n" \
    "\t/bshf            : Encrypt and archive\n" \
    "\t/erisa_bshf      : Compress and encrypt, then archive\n" \
    "\t/time            : Measure time required for compression/extraction\n" \
    "\n" \
    "source-file;\n" \
    "  Specifies the archive file name, or the file name to archive.\n" \
    "  Wildcards can be used when archiving.\n" \
    "  If /l is specified when archiving, the list file is used.\n" \
    "\n" \
    "destination;\n" \
    "  Specifies the extraction destination directory, or the archive file name.\n" \
    "\n"

#define EN_MSG_INPUT_FILENAME_TEXT \
    "No input file name was specified.\n"
#define EN_MSG_OUTPUT_FILENAME_TEXT \
    "No output file name was specified.\n"
#define EN_MSG_INVALID_USAGE_TEXT \
    "Invalid command-line syntax. Use /? to see usage.\n"
#define EN_MSG_FILE_LIST_WRITE_FAIL_TEXT \
    "Failed to write the file list.\n"
#define EN_MSG_ARCHIVE_HEADER_WRITE_FAIL_TEXT \
    "Failed to write the archive file header.\n"
#define EN_MSG_READ_FILE_FAIL_TEXT \
    "%s could not be read.\n"
#define EN_MSG_OPEN_FILE_FAIL_TEXT \
    "Could not open %s.\n"
#define EN_MSG_ARCHIVE_OPEN_FAIL_TEXT \
    "Failed to open the archive file.\n"
#define EN_MSG_LIST_READ_FAIL_TEXT \
    "Failed to read the list file.\n"
#define EN_MSG_FILE_OPEN_FAIL_TEXT \
    "Could not open %s.\n"
#define EN_MSG_FILE_OP_INTERRUPTED_TEXT \
    "\nFile operation was interrupted.\n"
#define EN_MSG_ADD_ENTRY_FAIL_TEXT \
    "Could not add %s to the file entry.\n"
#define EN_MSG_CREATE_DIR_FAIL_TEXT \
    "Failed to create directory %s.\n"
#define EN_MSG_WRITE_DONE_TIME_TEXT \
    "%s : write completed : %.2f [msec]\n"
#define EN_MSG_WRITE_DONE_BYTES_TEXT \
    "%s : write completed %d/%d [bytes]\n"
#define EN_MSG_WRITE_IN_PROGRESS_TEXT \
    "%s : writing... %d/%d [bytes]\r"
#define EN_MSG_PASSWORD_INCORRECT_TEXT \
    "The password may be incorrect.\n"
#define EN_MSG_FILE_CORRUPT_TEXT \
    "\n%s file is corrupted.\n"
#define EN_MSG_FILE_WRITE_INTERRUPTED_TEXT \
    "\nFile writing was interrupted.\n"
#define EN_MSG_FILE_OPEN_FAIL_NL_TEXT \
    "\nCould not open %s.\n"
#define EN_MSG_SUBDIR_OPEN_FAIL_TEXT \
    "Could not open subdirectory %s.\n"
#define EN_MSG_WRITE_IN_PROGRESS2_TEXT \
    "%s : writing... %d/%d [bytes]\r"
#define EN_MSG_EXCEPTION_CAPTION_TEXT \
    "Exception Error Information"
#define EN_MSG_SAVE_LOG_TITLE_TEXT \
    "Save Log File"
#define EN_MSG_CODE_DUMP_TEXT \
    "Code Dump;\r\n"
#define EN_MSG_STACK_DUMP_TEXT \
    "Stack Dump;\r\n"
#define EN_MSG_DATA_DUMP_TEXT \
    "Data Dump;\r\n"
#define EN_MSG_LOG_SAVED_PROMPT_TEXT \
    "The log file was saved.\nDo you want to continue processing?"
#define EN_MSG_OUTPUT_STRING_TEXT \
    "There are unreleased ESL memory blocks.\n"
#define EN_MSG_MEMORY_LIMIT_TEXT \
    "Cannot allocate a memory block larger than 256MB.\n"
#define EN_MSG_FILE_HEADER_WRITE_FAIL_TEXT \
    "Failed to write the file header.\n"
#define EN_MSG_FILE_HEADER_READ_FAIL_TEXT \
    "Failed to read the file header.\n"
#define EN_MSG_INVALID_FILE_HEADER_TEXT \
    "Invalid file header.\n"
#define EN_MSG_BREAKPOINT_EXCEPTION_TEXT \
    "A breakpoint exception occurred at %08XH.\nDo you want to continue?"
#define EN_MSG_PROGRAM_EXCEPTION_TEXT \
    "Program exception error:\n" \
    "    %s\n" \
    "    CS:EIP = %04X:%08X\n" \
    "\n" \
    "Do you want to save details to a log file?\n" \
    "\n" \
    "Note: Sending this log file to the developer may help fix the problem.\n" \
    "\n" \
    "Choose Yes to save the log and continue,\n" \
    "No to continue without saving the log,\n" \
    "Cancel to exit without saving the log."
#define EN_MSG_EXCEPTION_LOG_TEXT \
    "Module: %s\r\n" \
    "Exception error occurred in thread %08XH.\r\n" \
    "Exception error code: %08XH\r\n" \
    "Exception error type: %s\r\n" \
    "\r\n\r\n" \
    "Register dump;\r\n" \
    "CS:EIP  = %04X:%08X\r\n" \
    "EAX = %08X, EBX = %08X, ECX = %08X, EDX = %08X\r\n" \
    "ESI = %08X, EDI = %08X, EBP = %08X, ESP = %08X\r\n" \
    "DS = %04X, ES = %04X, FS = %04X, GS = %04X, SS = %04X\r\n" \
    "\r\n\r\n"
#define EN_MSG_ERI_HEADER_READ_FAIL_TEXT \
    "Could not read the ERI file header."
#define EN_MSG_ERI_VERSION_INVALID_TEXT \
    "Invalid ERI file version."
#define EN_MSG_IMAGE_HEADER_NOT_FOUND_TEXT \
    "Image information header was not found."
#define EN_MSG_WARN_READNEXTDATA_TEXT \
    "Warning: ReadNextData function is not overridden.\n"
#define EN_MSG_WARN_WRITENEXTDATA_TEXT \
    "Warning: WriteNextData function is not overridden.\n"
#define EN_MSG_XML_ERR_CLOSING_TAG_TEXT \
    "XML syntax error: no matching tag for </%s>.\n"
#define EN_MSG_XML_ERR_SLASH_TEXT \
    "XML syntax error: invalid '/' character in expression.\n"
#define EN_MSG_XML_ERR_ATTR_TEXT \
    "XML syntax error: invalid attribute syntax in <%s> tag.\n"
#define EN_MSG_XML_ERR_CHARCODE_TEXT \
    "XML syntax error: invalid character code in &#xxx; syntax.\n"
#define EN_MSG_XML_ERR_SEMICOLON_TEXT \
    "XML syntax error: &#xxx; syntax is not terminated by a semicolon.\n"
#define EN_MSG_XML_ERR_SPECIAL_CHAR_TEXT \
    "XML syntax error: special character must end with a semicolon.\n"
#define EN_MSG_XML_ERR_AMP_TEXT \
    "XML syntax error: '&' must be written as &amp;.\n"
#define EN_MSG_XML_ERR_MISSING_BRACKET_TEXT \
    "XML syntax error: missing closing bracket for </%s>.\n"
#define EN_MSG_INVALID_ENCODING_1_TEXT \
    "Invalid character encoding was specified."
#define EN_MSG_INVALID_ENCODING_2_TEXT \
    "Invalid character encoding was specified."
#define EN_MSG_EXC_PAGE_ACCESS_TEXT         "Page access violation"
#define EN_MSG_EXC_ALIGNMENT_TEXT           "Alignment exception"
#define EN_MSG_EXC_ARRAY_BOUNDS_TEXT        "Array bounds exception"
#define EN_MSG_EXC_FPU_DENORMAL_TEXT        "FPU denormal operand exception"
#define EN_MSG_EXC_FPU_ZERO_DIV_TEXT        "FPU zero divide exception"
#define EN_MSG_EXC_FPU_PRECISION_TEXT       "FPU precision exception"
#define EN_MSG_EXC_FPU_INVALID_OPERAND_TEXT "FPU invalid operand exception"
#define EN_MSG_EXC_FPU_OVERFLOW_TEXT        "FPU overflow exception"
#define EN_MSG_EXC_FPU_STACK_CHECK_TEXT     "FPU stack check exception"
#define EN_MSG_EXC_FPU_UNDERFLOW_TEXT       "FPU underflow exception"
#define EN_MSG_EXC_ZERO_DIV_TEXT            "Zero divide exception"
#define EN_MSG_EXC_OVERFLOW_TEXT            "Overflow exception"
#define EN_MSG_EXC_PRIVILEGED_INSTR_TEXT    "Privileged instruction exception"
#define EN_MSG_EXC_PAGE_TEXT                "Page exception"
#define EN_MSG_EXC_INVALID_INSTR_TEXT       "Invalid instruction exception"
#define EN_MSG_EXC_STACK_OVERFLOW_TEXT      "Stack overflow exception"
#define EN_MSG_EXC_INVALID_DISPOSITION_TEXT "Invalid disposition exception"
#define EN_MSG_EXC_GUARD_PAGE_TEXT          "Guard page exception"
#define EN_MSG_EXC_INVALID_EXCEPTION_TEXT   "Invalid exception"

#endif
