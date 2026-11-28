// The blocklist the distribution ships in the default group.
// Copyright (C) 2026 Pi-hole, LLC
// Licensed under the EUPL 1.2 - see LICENSE

#pragma once

#include <string>

namespace zanhole {

// Where a shipped default blocklist ended up. The three ways of recording it
// are all idempotent, so a repair never adds a second copy.
enum class DefaultBlocklist {
    already_present,        // nothing to do
    recorded_in_database,   // a row was inserted into gravity.db
    recorded_in_list_file,  // the database could not take it; adlists.list carries it
    could_not_record,       // neither worked; the caller carries on and reports it
};

// Records one of the shipped default blocklists in the gravity database, or in
// the adlists.list the gravity run migrates when the database cannot take the
// row (no adlist table yet, an older or half-built database, a database another
// process holds). Never fails the caller: a subscription the shipped default
// could not record is a message, not the end of an installation. Callers pass
// every address in kDefaultBlocklistAddresses.
DefaultBlocklist record_default_blocklist(const std::string& list_file,
                                          const std::string& database,
                                          const std::string& address);

}  // namespace zanhole
