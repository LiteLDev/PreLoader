# PreLoader

The [magicblob tool](tools/magicblob/README.md) exports encrypted runtime data
to JSON and reconstructs the original blob from JSON plus the matching game
executable. Optional name lists label known symbols; unknown symbols retain
their keys.

A library preloader for loading LeviLamina

This is the library preloader for [LeviLamina](https://github.com/LiteLDev/LeviLamina). It loads LeviLamina before game starts and provides MCAPIs required by LeviLamina and various mods. We uses windows delay load to expose and remap original symbol to our own symbol, and then we will provide them to mods.

## Install

```sh
lip install github.com/LiteLDev/PreLoader
```

## Usage

This is one of the prerequisites for using LeviLamina. You need to install this library preloader before using LeviLamina.

## Contributing

Ask questions by creating an issue.

PRs accepted.

## License

LGPL-3.0-or-later © LiteLDev
