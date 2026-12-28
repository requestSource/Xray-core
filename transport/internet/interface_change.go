package internet

import "sync"

var interfaceWatchers struct {
	sync.Mutex
	list map[*func()]struct{}
}

// OnInterfaceChange has f called, on a goroutine of its own, each time the
// interface that Xray's own sockets are bound to becomes another one. It is for
// sockets that live on: the binding of an open socket does not follow. The
// returned function ends it.
func OnInterfaceChange(f func()) (stop func()) {
	key := &f
	interfaceWatchers.Lock()
	defer interfaceWatchers.Unlock()
	if interfaceWatchers.list == nil {
		interfaceWatchers.list = make(map[*func()]struct{})
	}
	interfaceWatchers.list[key] = struct{}{}
	return func() {
		interfaceWatchers.Lock()
		defer interfaceWatchers.Unlock()
		delete(interfaceWatchers.list, key)
	}
}

// InterfaceChanged tells those who asked with OnInterfaceChange. It does not
// wait for them.
func InterfaceChanged() {
	interfaceWatchers.Lock()
	defer interfaceWatchers.Unlock()
	for f := range interfaceWatchers.list {
		go (*f)()
	}
}
