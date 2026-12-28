Added

- The HTTP listeners of the lab (`inscope` and the port 80 of `exclusion_web`) write a `request` line with the method, path and host of each request into their connection log while the log folder holds a file named `log-requests`. `mr_020.LabFiles` creates that file, and without it the log is as before. A requirement test can now see which path a platform asked for on a live lab, which the MR-020 benign controls need. Part of #209.
