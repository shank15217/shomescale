"""Lab-only fixture builders F1-F8 (shomescale acceptance matrix section 2).

Nothing in here may bind non-loopback host ports, touch the host's real
network namespace beyond disposable netns created by f_netns, or start any
persistent service. Every builder is context-scoped and cleans itself up.
"""
