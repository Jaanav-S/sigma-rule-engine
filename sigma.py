"""Evaluate Sigma detection rules against JSON events."""

import argparse
import base64
import fnmatch
import ipaddress
import json
import re
import sys
from pathlib import Path
