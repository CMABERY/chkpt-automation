# Decision: bind a file snapshot when CHKPT creates a checkpoint

Accepted scope: one explicitly enrolled session, at most one bound project root, plus exact digest-pinned artifacts. No root means no scan. OMP’s native exploration checkpoint alone records conversation state, not workspace bytes.

Use a synchronous producer rather than a filesystem watcher. Waiting for a watcher would let the next command alter files before they are captured; a snapshot of tool-touched paths would miss inputs and shell-generated files. Prepare the file archive, append its digest in an OMP custom entry, then seal the actual journal prefix through that entry. Publish the package and receipt together; an attempted binding without a sealed package is not a successful file checkpoint. Restore into a new directory only.

The operator gets one save action and one offline recovery format, at the cost of retaining a journal prefix and selected bytes per checkpoint. No content-addressed deduplication or automatic deletion of older saves is assumed. If simultaneous uncoordinated writers need a single atomic disk instant, use a filesystem snapshot beneath the same binding.
