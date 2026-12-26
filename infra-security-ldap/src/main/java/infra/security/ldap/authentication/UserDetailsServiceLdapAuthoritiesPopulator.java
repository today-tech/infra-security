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

import infra.util.Assert;

import java.util.Collection;

import infra.ldap.core.DirContextOperations;
import infra.security.core.GrantedAuthority;
import infra.security.core.userdetails.UserDetailsService;
import infra.security.ldap.userdetails.LdapAuthoritiesPopulator;

/**
 * Simple LdapAuthoritiesPopulator which delegates to a UserDetailsService, using the name
 * which was supplied at login as the username.
 *
 * @author Luke Taylor
 */
public class UserDetailsServiceLdapAuthoritiesPopulator implements LdapAuthoritiesPopulator {

  private final UserDetailsService userDetailsService;

  public UserDetailsServiceLdapAuthoritiesPopulator(UserDetailsService userService) {
    Assert.notNull(userService, "userDetailsService is required");
    this.userDetailsService = userService;
  }

  @Override
  public Collection<? extends GrantedAuthority> getGrantedAuthorities(DirContextOperations userData,
          String username) {
    return this.userDetailsService.loadUserByUsername(username).getAuthorities();
  }

}
