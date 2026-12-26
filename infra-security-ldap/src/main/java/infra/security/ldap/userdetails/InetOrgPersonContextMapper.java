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

package infra.security.ldap.userdetails;

import infra.util.Assert;

import java.util.Collection;

import infra.ldap.core.DirContextAdapter;
import infra.ldap.core.DirContextOperations;
import infra.security.core.GrantedAuthority;
import infra.security.core.userdetails.UserDetails;

/**
 * @author Luke Taylor
 */
public class InetOrgPersonContextMapper implements UserDetailsContextMapper {

  @Override
  public UserDetails mapUserFromContext(DirContextOperations ctx, String username,
          Collection<? extends GrantedAuthority> authorities) {
    InetOrgPerson.Essence p = new InetOrgPerson.Essence(ctx);
    p.setUsername(username);
    p.setAuthorities(authorities);
    return p.createUserDetails();

  }

  @Override
  public void mapUserToContext(UserDetails user, DirContextAdapter ctx) {
    Assert.isInstanceOf(InetOrgPerson.class, user, "UserDetails must be an InetOrgPerson instance");
    InetOrgPerson p = (InetOrgPerson) user;
    p.populateContext(ctx);
  }

}
