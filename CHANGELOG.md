# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
As this project is a Haskell Cabal project, it follows the [Package Versioning Policy](https://pvp.haskell.org/).

## [1.0.4] - 2026-12-02

## Changed

- The base upper bound has been relaxed to < 5 as it was blocking builds with GHC 9.10.3.

## [1.0.3] - 2026-12-01

### Added

- Added `maxAge` which allows the safe construction of the `MaxAge` variant of `Expiry` via
a type-level natural number.

## [1.0.2] - 2026-11-30

### Changed

- Relaxed cabal bounds as they couldn't be satisfied building with GHC 9.8.4.
- flake.nix now builds against GHC 9.8.4 for parity with Hackage.

This is not an x-revision as a source change was necessary to Senbei.hs,
Data.Text does not yet export `show`.

## [1.0.1] - 2026-11-30

### Changed

- Relaxed GHC2024 constraint in Cabal to enable Hackage to build.

## [1.0.0] - 2026-11-24

### Added

- Initial release.
