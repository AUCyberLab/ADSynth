import sys


def allow_all_characters():
    """
    Print a question mark for every character that the console cannot show.

    Redirected output on Windows often has an encoding without characters such
    as an arrow or a check mark, and print() would stop the program.
    """
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
