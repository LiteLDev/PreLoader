#include "pl/internal/Logger.h"

#include <cstdarg>
#include <cstdio>

#include <windows.h>

extern "C" {
extern bool pl_color_log;
}

namespace pl::log {
namespace {

void write_line(int level, char const* fmt, va_list args) {
    SYSTEMTIME st{};
    GetLocalTime(&st);

    char msg[2048];
    int n = std::vsnprintf(msg, sizeof(msg), fmt, args);
    if (n < 0) msg[0] = '\0';
    msg[sizeof(msg) - 1] = '\0';

    char const* prefix = "IFO";
    char const* color = "\x1b[38;2;032;178;170m";
    char const* text_color = "\x1b[0m";
    if (level == 1) {
        prefix = "WRN";
        color = "\x1b[33m";
    } else if (level == 2) {
        prefix = "ERR";
        color = "\x1b[31m";
    }

    bool color_on = pl_color_log;
    if (color_on) {
        std::fprintf(stdout,
                     "\x1b[38;2;173;216;230m%02u:%02u:%02u.%03u\x1b[0m %s%s\x1b[0m "
                     "[PreLoader] %s\n",
                     (unsigned)st.wHour, (unsigned)st.wMinute,
                     (unsigned)st.wSecond, (unsigned)st.wMilliseconds,
                     color, prefix, msg);
    } else {
        std::fprintf(stdout, "%02u:%02u:%02u.%03u %s [PreLoader] %s\n",
                     (unsigned)st.wHour, (unsigned)st.wMinute,
                     (unsigned)st.wSecond, (unsigned)st.wMilliseconds,
                     prefix, msg);
    }
    (void)text_color;
    std::fflush(stdout);
}

} // namespace

void info(char const* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    write_line(0, fmt, args);
    va_end(args);
}

void warn(char const* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    write_line(1, fmt, args);
    va_end(args);
}

void error(char const* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    write_line(2, fmt, args);
    va_end(args);
}

} // namespace pl::log
