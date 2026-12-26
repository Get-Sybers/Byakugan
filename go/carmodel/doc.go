// Package carmodel is Byakugan's data model, for a program outside the engine
// that writes or reads CAR rows: the header every row carries, the CAR objects
// with their fields and actions, the columns of the rows that are not an
// object's (a relationship, an inferred node, a content node), the shape of a
// car.db, the SQLite file in which another producer hands over finished CAR,
// what a row takes from the process it is linked to, and the names of the
// accounts Windows runs its own services under.
//
// It is the model the engine itself works by (internal/carmodel), generated
// from the schema in SSOT/model/. Nothing here names a column, an object, a
// field or an action of its own, so a program that imports it at a pinned
// version has the model of that version and cannot drift from it. Each list is
// a copy: no caller can change the model for another.
//
// types.go has the same classes as Go types, for a program that handles rows: a
// struct for each, and constants for each closed set of values. A column holds
// one kind of value, whatever the source of a row wrote: a process id is a
// number, and an address, which can be too large for one, is a text. Where the
// texts of a column have one form, such as a hash in small letters, Written gives
// it to a value.
//
// It is a package of the engine's module, github.com/Get-Sybers/Byakugan/go,
// which has no dependencies: importing it brings in nothing else.
package carmodel
