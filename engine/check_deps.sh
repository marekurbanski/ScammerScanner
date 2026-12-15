#!/bin/bash
# Checks that the tools a script needs are installed and offers to install missing ones.
# Meant to be sourced:   . engine/check_deps.sh ; check_deps lsof whois
#
# The Python engine uses only the standard library, so there are no Python packages to install.

## Prints the command that installs a tool on this system (empty if unknown).
function install_command {
    local tool="$1" os
    os=$(uname -s)
    case "$tool" in
	python3)
	    if [ "$os" = "Darwin" ]; then echo "xcode-select --install"
	    elif command -v apt-get >/dev/null 2>&1; then echo "sudo apt-get install -y python3"
	    elif command -v dnf >/dev/null 2>&1; then echo "sudo dnf install -y python3"
	    fi ;;
	VBoxManage)
	    if [ "$os" = "Darwin" ] && command -v brew >/dev/null 2>&1; then echo "brew install --cask virtualbox"
	    elif command -v apt-get >/dev/null 2>&1; then echo "sudo apt-get install -y virtualbox"
	    fi ;;
	whois|lsof)
	    if [ "$os" = "Darwin" ] && command -v brew >/dev/null 2>&1; then echo "brew install $tool"
	    elif command -v apt-get >/dev/null 2>&1; then echo "sudo apt-get install -y $tool"
	    elif command -v dnf >/dev/null 2>&1; then echo "sudo dnf install -y $tool"
	    fi ;;
    esac
    }

## Manual instructions for tools that can't be installed automatically here.
function manual_hint {
    case "$1" in
	VBoxManage) echo "Download VirtualBox from https://www.virtualbox.org/wiki/Downloads" ;;
	python3)    echo "Install Python 3 from https://www.python.org/downloads/" ;;
	*)          echo "Install '$1' with your system's package manager." ;;
    esac
    }

## Is the tool usable? python3 must also be 3.8 or newer.
function tool_ok {
    if [ "$1" = "python3" ]; then
	python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1
    else
	command -v "$1" >/dev/null 2>&1
    fi
    }

## check_deps tool1 tool2 ...  -> returns 0 when everything is available
function check_deps {
    local tool cmd answer missing=""
    for tool in "$@"; do
	tool_ok "$tool" || missing="$missing $tool"
    done
    [ -z "$missing" ] && return 0

    echo "Missing required tools:$missing"
    for tool in $missing; do
	cmd=$(install_command "$tool")
	if [ -z "$cmd" ]; then
	    echo "  - $tool: $(manual_hint "$tool")"
	    continue
	fi
	echo
	printf "Install %s now with:  %s  ? [y/N] " "$tool" "$cmd"
	read -r answer
	case "$answer" in
	    [yY]|[yY][eE][sS]|[tT]|[tT][aA][kK])
		bash -c "$cmd"
		if [ "$tool" = "python3" ] && [ "$(uname -s)" = "Darwin" ]; then
		    echo "Finish the Command Line Tools installation in the window that opened, then run this script again."
		fi ;;
	    *) echo "  Skipped. $(manual_hint "$tool")" ;;
	esac
    done

    missing=""
    for tool in "$@"; do
	tool_ok "$tool" || missing="$missing $tool"
    done
    if [ -n "$missing" ]; then
	echo
	echo "Still missing:$missing - install it and run the script again."
	return 1
    fi
    echo "All required tools are installed."
    return 0
    }
