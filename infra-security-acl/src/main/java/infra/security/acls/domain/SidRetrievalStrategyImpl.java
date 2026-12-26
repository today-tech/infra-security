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

package infra.security.acls.domain;

import infra.util.Assert;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import infra.security.access.hierarchicalroles.NullRoleHierarchy;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.acls.model.Sid;
import infra.security.acls.model.SidRetrievalStrategy;
import infra.security.core.Authentication;
import infra.security.core.GrantedAuthority;

/**
 * Basic implementation of {@link SidRetrievalStrategy} that creates a {@link Sid} for the
 * principal, as well as every granted authority the principal holds. Can optionally have
 * a <tt>RoleHierarchy</tt> injected in order to determine the extended list of
 * authorities that the principal is assigned.
 * <p>
 * The returned array will always contain the {@link PrincipalSid} before any
 * {@link GrantedAuthoritySid} elements.
 *
 * @author Ben Alex
 */
public class SidRetrievalStrategyImpl implements SidRetrievalStrategy {

  private RoleHierarchy roleHierarchy = new NullRoleHierarchy();

  public SidRetrievalStrategyImpl() {
  }

  public SidRetrievalStrategyImpl(RoleHierarchy roleHierarchy) {
    Assert.notNull(roleHierarchy, "RoleHierarchy is required");
    this.roleHierarchy = roleHierarchy;
  }

  @Override
  public List<Sid> getSids(Authentication authentication) {
    Collection<? extends GrantedAuthority> authorities = this.roleHierarchy
            .getReachableGrantedAuthorities(authentication.getAuthorities());
    List<Sid> sids = new ArrayList<>(authorities.size() + 1);
    sids.add(new PrincipalSid(authentication));
    for (GrantedAuthority authority : authorities) {
      sids.add(new GrantedAuthoritySid(authority));
    }
    return sids;
  }

}
