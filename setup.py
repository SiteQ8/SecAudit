#!/usr/bin/env python3
"""
Setup script for SecAudit
"""

from setuptools import setup, find_packages
import os

# Read README for long description
def read_readme():
    with open("README.md", "r", encoding="utf-8") as fh:
        return fh.read()

# Read requirements
def read_requirements():
    with open("requirements.txt", "r", encoding="utf-8") as fh:
        return [line.strip() for line in fh if line.strip() and not line.startswith("#")]

setup(
    name="secaudit",
    version="1.0.0",
    author="Ali AlEnezi",
    description="Assesses one web site and writes a summary, a technical report, JSON and CSV",
    long_description=read_readme(),
    long_description_content_type="text/markdown",
    url="https://github.com/SiteQ8/SecAudit",
    packages=find_packages(),
    py_modules=["secaudit"],
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Operating System :: OS Independent",
    ],
    python_requires=">=3.10",
    install_requires=read_requirements(),
    entry_points={
        "console_scripts": [
            "secaudit=secaudit:run",
        ],
    },
    keywords="security, vulnerability, assessment, penetration-testing, cybersecurity",
    project_urls={
        "Bug Reports": "https://github.com/SiteQ8/SecAudit/issues",
        "Source": "https://github.com/SiteQ8/SecAudit",
        "Documentation": "https://github.com/SiteQ8/SecAudit#readme",
    },
)
