/** Binary files, addresses, locations, metadata, and segments. */

class File extends @file {
  File() { files(this, _) }
  string getName() { files(this, result) }
  string toString() { result = this.getName() }
}

class BinaryInput extends @binary_input {
  BinaryInput() { binary_inputs(this, _, _, _, _) }
  File getFile() { binary_inputs(this, result, _, _, _) }
  string getComparisonKey() { binary_inputs(this, _, result, _, _) }
  string getRole() { binary_inputs(this, _, _, result, _) }
  int getOrdinal() { binary_inputs(this, _, _, _, result) }
  predicate isBefore() { this.getRole() = "before" }
  predicate isAfter() { this.getRole() = "after" }
  string toString() { result = this.getRole() + ":" + this.getFile().getName() }
}

class Location extends @location {
  Location() { locations(this, _, _, _, _, _) }
  File getFile() { locations(this, result, _, _, _, _) }
  int getStartLine() { locations(this, _, result, _, _, _) }
  int getStartColumn() { locations(this, _, _, result, _, _) }
  int getEndLine() { locations(this, _, _, _, result, _) }
  int getEndColumn() { locations(this, _, _, _, _, result) }
  string toString() { result = this.getFile().getName() + ":" + this.getStartLine() }
}

class Address extends @address {
  Address() { addresses(this, _, _) }
  File getFile() { addresses(this, result, _) }
  string getValue() { addresses(this, _, result) }
  predicate before(Address other) { this.getValue() < other.getValue() }
  predicate beforeOrEqual(Address other) { this.getValue() <= other.getValue() }
  string toString() { result = this.getValue() }
}

class DatabaseMetadata extends @database_metadata {
  DatabaseMetadata() { database_metadata(this, _, _, _, _, _, _, _, _, _) }
  File getFile() { database_metadata(this, result, _, _, _, _, _, _, _, _) }
  string getArchitecture() { database_metadata(this, _, result, _, _, _, _, _, _, _) }
  int getBitness() { database_metadata(this, _, _, result, _, _, _, _, _, _) }
  string getFormat() { database_metadata(this, _, _, _, result, _, _, _, _, _) }
  string getMd5() { database_metadata(this, _, _, _, _, result, _, _, _, _) }
  string getSha256() { database_metadata(this, _, _, _, _, _, result, _, _, _) }
  string getCrc32() { database_metadata(this, _, _, _, _, _, _, result, _, _) }
  int getFileSize() { database_metadata(this, _, _, _, _, _, _, _, result, _) }
  Address getBaseAddress() { database_metadata(this, _, _, _, _, _, _, _, _, result) }
  string getAddressBase() { result = this.getBaseAddress().getValue() }
  string toString() { result = this.getFile().getName() }
}

class Segment extends @segment {
  Segment() { segments(this, _, _, _, _, _) }
  File getFile() { segments(this, result, _, _, _, _) }
  string getName() { segments(this, _, result, _, _, _) }
  Address getStartAddress() { segments(this, _, _, result, _, _) }
  Address getEndAddress() { segments(this, _, _, _, result, _) }
  string getAddressStart() { result = this.getStartAddress().getValue() }
  string getAddressEnd() { result = this.getEndAddress().getValue() }
  int getPermissions() { segments(this, _, _, _, _, result) }
  predicate contains(Address address) {
    address.getFile() = this.getFile() and
    this.getStartAddress().beforeOrEqual(address) and
    address.before(this.getEndAddress())
  }
  predicate isExecutable() { this.getPermissions().bitAnd(4) = 4 }
  string toString() { result = this.getName() }
}
