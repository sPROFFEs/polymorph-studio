# Third-party distribution notes

The public Python wheel and source archive contain Polymorph source code and resources. Qt and h11 are declared as dependencies and fetched separately during local installation.

Bundled desktop archives require a documented compatible basis for the exact files being distributed. Polymorph's inherited license text is GPLv2. PySide6 Essentials and Shiboken offer LGPLv3/GPLv3 or commercial terms. Include the appropriate licenses, notices and corresponding source or compliant offer before uploading a combined bundle. PyInstaller uses a bootloader exception for generated applications. [GNU license compatibility](https://www.gnu.org/licenses/license-list.html#LGPLv3)

Scapy and optional console dependencies are outside the desktop binary. The historical ARP redirection module carries its own GPLv3-or-later notice and is excluded from installation artifacts. TShark, dumpcap, Npcap, NetfilterQueue and WinDivert are external. Neither the application nor the build scripts install or bundle network drivers.

The HTTP audit backend uses the MIT-licensed h11 parser. Native archives include its license in `licenses/h11-MIT.txt`. [h11 license](https://github.com/python-hyper/h11/blob/v0.16.0/LICENSE.txt)

- [Qt for Python licensing](https://doc.qt.io/qtforpython-6/overviews/qtdoc-lgpl.html)
- [PyInstaller license and exception](https://pyinstaller.org/en/stable/license.html)
- [Python license](https://docs.python.org/3/license.html)
