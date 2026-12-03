# File from polymorph project
# Copyright (C) 2020 Santiago Hernandez Ramos <shramos@protonmail.com>
# For more information about the project: https://github.com/shramos/polymorph

class Interceptor:
    """Compatibility entry point for the retired in-process interception path."""

    def __init__(self, template=None, **options):
        self.template = template

    def intercept(self):
        raise RuntimeError(
            "Legacy active interception is unavailable. Use passive capture or offline analysis."
        )
