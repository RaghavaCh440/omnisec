from setuptools import setup, find_packages

with open("README.md", encoding="utf-8") as f:
    long_description = f.read()

setup(
    name="omnisec",
    version="1.1.1",
    author="Raghava Chellu",
    description="Omni Security & Intelligence Library — AI, MFT, GCS, CyberSecurity, Internet",
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/omnisec/omnisec",
    packages=find_packages(exclude=["tests*", "examples*"]),
    python_requires=">=3.9",
    install_requires=[
        "requests>=2.28.0",
    ],
    extras_require={
        "ai": [
            "anthropic>=0.25.0",
        ],
        "mft": [
            "paramiko>=3.0.0",
            "cryptography>=41.0.0",
        ],
        "gcs": [
            "google-cloud-storage>=2.10.0",
        ],
        "security": [
            "cryptography>=41.0.0",
        ],
        "internet": [
            "requests>=2.28.0",
            "dnspython>=2.4.0",
        ],
        "all": [
            "anthropic>=0.25.0",
            "paramiko>=3.0.0",
            "cryptography>=41.0.0",
            "google-cloud-storage>=2.10.0",
            "dnspython>=2.4.0",
        ],
    },
    classifiers=[
        "Development Status :: 4 - Beta",
        "Intended Audience :: Developers",
        "Intended Audience :: Information Technology",
        "Topic :: Security",
        "Topic :: Internet",
        "Topic :: System :: Networking",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    keywords=[
        "security", "cybersecurity", "ai", "mft",
        "managed-file-transfer", "gcs", "google-cloud-storage",
        "internet", "networking", "encryption", "sftp",
        "threat-intelligence", "ioc", "osint",
    ],
    entry_points={
        "console_scripts": [
            "omnisec=omnisec.cli:main",
        ],
    },
)
