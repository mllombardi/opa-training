package hours

default open := false

open if {
	[hour, _, _] := time.clock([time.now_ns(), "America/New_York"])
	hour >= 9
	hour < 18
}
