# Security

If you found a way out of the cell, please do not open a public issue. Use "Report a vulnerability" on the
[Security page](https://github.com/FinAegis/modelcell/security) of this repository, or write to `info@shareloom.net`.

Please say which Linux distribution and kernel you use, what `modelcell check` prints, and how to repeat what you did.
We answer within a week, and we name you in the fix if you wish.

These are ways out of the cell:

- reading or changing a file that `--read` does not name
- reaching the network or another program's socket
- starting another process, or touching one
- running the server although a part of the confinement is not in force

The limits that the README names under "What it does not do" are known.
