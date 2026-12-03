# File from polymorph project
# Copyright (C) 2020 Santiago Hernandez Ramos <shramos@protonmail.com>
# For more information about the project: https://github.com/shramos/polymorph

import hexdump
from termcolor import colored
import sys
from prompt_toolkit.shortcuts import confirm
from polymorph.UI.command_parser import CommandParser
from collections import OrderedDict
import os
from os.path import dirname
import polymorph


class Interface(object):
    EXIT = ['quit', 'exit', 'q']
    RET = ['return', 'back', 'b']

    def __init__(self):
        self._poisoner = None
        self._polym_path = dirname(polymorph.__file__)

    @staticmethod
    def print_help(hdict):
        print("Usage:", hdict['usage'])
        print("     ", hdict["description"])
        print("\n      Options:")
        for k in hdict["options"]:
            print('\t', k, '\t\t', hdict["options"][k], sep="")
        print("")

    @staticmethod
    def color_dump(raw, start, end=None):
        row = int(start / 16) * 77
        st = ((start % 16) * 3) + row + 10
        hd = hexdump.hexdump(raw, 'return')
        if end:
            srow = int(end / 16) * 77
            stop = ((end % 16) * 3) + srow + 10
            print(hd[:st], colored(hd[st:stop], 'cyan'),
                  hd[stop:], '\n', sep="")
        else:
            print(hd[:st], colored(hd[st:], 'cyan'), '\n', sep="")

    def exit_program(self):
        answer = confirm("Are you sure you want to exit?")
        if answer:
            print("\nBye Bye! See you soon!")
            sys.exit()

    def _spoof(self, command):
        self._print_error("Legacy ARP redirection is unavailable in this interface.")

    @staticmethod
    def _spoof_opts():
        """Returns command options in a form that can be handled by the
        command parser."""
        opts = {"-h": {"type": bool,
                       "default": False},
                "-t": {"type": str,
                       "default": None},
                "-g": {"type": str,
                       "default": None},
                "-i": {"type": str,
                       "default": None}}

        return opts

    @staticmethod
    def _spoof_help():
        """Builds the help for the spoof command."""
        options = OrderedDict([
            ("-h", "prints the help."),
            ("-t", "targets to perform the ARP spoofing. Separated by ','"),
            ("-g", "gateway to perform the ARP spoofing"),
            ("-i", "network interface.")
        ])
        return OrderedDict([
            ("name", "spoof"),
            ("usage", "spoof -t <targets> -g <gateway>"),
            ("description", "Performs an ARP spoofing between machines in the network."),
            ("options", options)
        ])

    @staticmethod
    def _clear():
        print("\033[2J\033[H", end="")

    @staticmethod
    def _wrong_command():
        Interface._print_error("Wrong command (tab to show the commands)")

    @staticmethod
    def _argument_error():
        Interface._print_error("Wrong argument (-h to show the options)")

    @staticmethod
    def _print_error(text):
        print("[", colored("!", 'red', attrs=['bold']), "]",
              " %s\n" % text, sep="")

    @staticmethod
    def _print_info(text):
        print("[", colored("+", 'green', attrs=['bold']), "]",
              " %s\n" % text, sep="")
