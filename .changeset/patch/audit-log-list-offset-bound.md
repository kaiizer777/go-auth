Audit log listing now rejects offsets above the maximum bound and clamps them in the service layer so stores never receive an unbounded offset.
