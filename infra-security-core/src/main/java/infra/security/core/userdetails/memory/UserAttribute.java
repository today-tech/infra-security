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

package infra.security.core.userdetails.memory;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.Vector;

import infra.security.core.GrantedAuthority;
import infra.security.core.authority.SimpleGrantedAuthority;
import infra.security.provisioning.InMemoryUserDetailsManager;

/**
 * Used by {@link InMemoryUserDetailsManager} to
 * temporarily store the attributes associated with a user.
 *
 * @author Ben Alex
 */
public class UserAttribute {

  private List<GrantedAuthority> authorities = new Vector<>();

  private @Nullable String password;

  private boolean enabled = true;

  public void addAuthority(GrantedAuthority newAuthority) {
    this.authorities.add(newAuthority);
  }

  public List<GrantedAuthority> getAuthorities() {
    return this.authorities;
  }

  /**
   * Set all authorities for this user.
   *
   * @param authorities {@link List} &lt;{@link GrantedAuthority}&gt;
   */
  public void setAuthorities(List<GrantedAuthority> authorities) {
    this.authorities = authorities;
  }

  /**
   * Set all authorities for this user from String values. It will create the necessary
   * {@link GrantedAuthority} objects.
   *
   * @param authoritiesAsStrings {@link List} &lt;{@link String}&gt;
   */
  public void setAuthoritiesAsString(List<String> authoritiesAsStrings) {
    setAuthorities(new ArrayList<>(authoritiesAsStrings.size()));
    for (String authority : authoritiesAsStrings) {
      addAuthority(new SimpleGrantedAuthority(authority));
    }
  }

  public @Nullable String getPassword() {
    return this.password;
  }

  public boolean isEnabled() {
    return this.enabled;
  }

  public boolean isValid() {
    return (this.password != null) && (this.authorities.size() > 0);
  }

  public void setEnabled(boolean enabled) {
    this.enabled = enabled;
  }

  public void setPassword(String password) {
    this.password = password;
  }

}
