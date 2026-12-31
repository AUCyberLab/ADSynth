__all__ = ()

import sys
from adsynth.ADSynth import MainMenu
from adsynth.helpers.console import allow_all_characters

def main():    
    allow_all_characters()
    try:
        MainMenu().cmdloop()
    except KeyboardInterrupt:
        print("Exiting ADSynth")
        sys.exit()
