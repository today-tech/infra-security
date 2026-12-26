/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.ldap.authentication;

import org.jspecify.annotations.NullMarked;
import org.jspecify.annotations.Nullable;

import infra.ldap.core.DirContextOperations;
import infra.security.core.userdetails.UsernameNotFoundException;
import infra.security.ldap.search.LdapUserSearch;

/**
 * @author Luke Taylor
 */
@NullMarked
public class MockUserSearch implements LdapUserSearch {

	@Nullable DirContextOperations user;

	public MockUserSearch() {
	}

	public MockUserSearch(DirContextOperations user) {
		this.user = user;
	}

	@Override
	public DirContextOperations searchForUser(String username) {
		if (this.user == null) {
			throw UsernameNotFoundException.fromUsername(username);
		}
		return this.user;
	}

}
