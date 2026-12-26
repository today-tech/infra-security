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

import java.util.Collection;

import infra.ldap.core.DirContextOperations;
import infra.security.core.GrantedAuthority;
import infra.security.core.authority.AuthorityUtils;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;

/**
 * @author Luke Taylor
 */
public final class NullLdapAuthoritiesPopulator implements LdapAuthoritiesPopulator {

  @Override
  public Collection<GrantedAuthority> getGrantedAuthorities(DirContextOperations userDetails, String username) {
    return AuthorityUtils.NO_AUTHORITIES;
  }

}
