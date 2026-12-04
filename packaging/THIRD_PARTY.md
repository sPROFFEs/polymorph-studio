# Third-party distribution notes

Native archives are local build outputs until the repository owner verifies licensing for the exact files being distributed. Polymorph's inherited license text is GPLv2. PySide6 Essentials and Shiboken offer LGPLv3/GPLv3 or commercial terms. The owner needs a documented compatible basis and any required licenses, notices, and corresponding Qt/PySide source or compliant offer before uploading combined binaries. PyInstaller uses a bootloader exception for generated applications. Include the relevant Python, Qt, Shiboken and PyInstaller notices and corresponding source as required by the approved terms.

Scapy and optional console dependencies are outside the desktop binary. The historical ARP redirection module carries its own GPLv3-or-later notice and is excluded from installation artifacts. TShark, dumpcap, Npcap, NetfilterQueue and WinDivert are external. Neither the application nor the build scripts install or bundle network drivers.

The HTTP audit backend uses the MIT-licensed h11 parser. Native archives include its license in `licenses/h11-MIT.txt`. [h11 license](https://github.com/python-hyper/h11/blob/v0.16.0/LICENSE.txt)

- [Qt for Python licensing](https://doc.qt.io/qtforpython-6/overviews/qtdoc-lgpl.html)
- [PyInstaller license and exception](https://pyinstaller.org/en/stable/license.html)
- [Python license](https://docs.python.org/3/license.html)
