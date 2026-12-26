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

package infra.security.web.authentication.preauth;

import java.io.Serial;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;

import infra.security.core.GrantedAuthority;
import infra.security.core.authority.GrantedAuthoritiesContainer;
import infra.security.web.authentication.WebAuthenticationDetails;
import infra.web.ServerHttpExchange;

/**
 * This WebAuthenticationDetails implementation allows for storing a list of
 * pre-authenticated Granted Authorities.
 *
 * @author Ruud Senden
 * @author Luke Taylor
 */
public class PreAuthenticatedGrantedAuthoritiesWebAuthenticationDetails extends WebAuthenticationDetails
        implements GrantedAuthoritiesContainer {

  @Serial
  private static final long serialVersionUID = 1L;

  private final List<GrantedAuthority> authorities;

  public PreAuthenticatedGrantedAuthoritiesWebAuthenticationDetails(ServerHttpExchange request,
          Collection<? extends GrantedAuthority> authorities) {
    super(request);
    List<GrantedAuthority> temp = new ArrayList<>(authorities.size());
    temp.addAll(authorities);
    this.authorities = Collections.unmodifiableList(temp);
  }

  @Override
  public List<GrantedAuthority> getGrantedAuthorities() {
    return this.authorities;
  }

  @Override
  public String toString() {
    StringBuilder sb = new StringBuilder();
    sb.append(super.toString()).append("; ");
    sb.append(this.authorities);
    return sb.toString();
  }

}
