/*:::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
 *:::::
 *::::: Project      : [ 0xDEADBEEF ] - Linux Process & Memory Inspector
 *::::: Author       : [ Dev.Basil  ]
 *::::: Language     : [ C++17 / POSIX & Linux Kernel API ]
 *::::: Subsystem    : [ Virtual Memory, VmRSS, Maps & File Descriptors ]
 *:::::
 *::::: Architecture : Direct procfs parsing (/proc/[pid]/{comm,status,maps,fd})
 *:::::                with zero external dependencies.
 *::::: Capabilities : - Live process enumeration & RSS memory footprint audit
 *:::::                - Virtual memory segment tracing (maps)
 *:::::                - Open file descriptor & socket auditing (fd)
 *:::::                - Forced task termination via SIGKILL
 *:::::
 *::::: Build        : g++ -O2 -std=c++17 -Wall -Wextra deadbeef.cpp -o deadbeef
 *::::: Warning      : Operates directly on live PIDs; SIGKILL is irreversible.
 *:::::
 *:::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::::
 */
/*
  ▄▄▄▄         ▄▄▄▄   ▄▄▄▄▄▄   ▄▄   ▄▄▄▄   ▄▄▄▄▄  ▄▄▄▄▄▄ ▄▄▄▄▄▄ ▄▄▄▄▄▄
 ▄▀  ▀▄ ▄   ▄  █   ▀▄ █        ██   █   ▀▄ █    █ █      █      █
 █  ▄ █  █▄█   █    █ █▄▄▄▄▄  █  █  █    █ █▄▄▄▄▀ █▄▄▄▄▄ █▄▄▄▄▄ █▄▄▄▄▄
 █    █  ▄█▄   █    █ █       █▄▄█  █    █ █    █ █      █      █
  █▄▄█  ▄▀ ▀▄  █▄▄▄▀  █▄▄▄▄▄ █    █ █▄▄▄▀  █▄▄▄▄▀ █▄▄▄▄▄ █▄▄▄▄▄ █
*/

#include <iostream>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <dirent.h>
#include <sys/types.h>
#include <signal.h>
#include <unistd.h>
#include <thread>
#include <chrono>
using namespace std;
// define
#define reset      "\033[0m "
#define red        "\033[31m"
#define green      "\033[32m"
#define yellow     "\033[33m"
#define blue        "\033[34m"
#define magenta    "\033[35m"
#define cyan       "\033[36m"
#define white      "\033[37m"
#define bg_black   "\033[40m"
#define bg_red     "\033[41m"
#define bg_green   "\033[42m"
#define bg_yellow  "\033[43m"
#define bg_blue    "\033[44m"
#define bg_magenta "\033[45m"
#define bg_cyan    "\033[46m"
#define bg_white   "\033[47m"