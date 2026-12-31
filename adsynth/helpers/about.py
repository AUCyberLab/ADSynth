from tabulate import tabulate
from adsynth.utils.colors import O, W


SW_NAME = "ADSynth"
# These two values must agree with CITATION.cff
SW_VERSION = "2.0.0"
RELEASE_DATE = "2026-09-29"


def print_adsynth_software_information():
    print()
    print(tabulate([[O + 'Software name:' + W, SW_NAME],
                    [O + 'Version:' + W, SW_VERSION],
                    [O + 'Release date:' + W, RELEASE_DATE]], tablefmt='grid'))
    print()