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

package infra.security.web.authentication.switchuser;

import org.jspecify.annotations.Nullable;

import java.io.Serial;

import infra.security.authentication.event.AbstractAuthenticationEvent;
import infra.security.core.Authentication;
import infra.security.core.userdetails.UserDetails;

/**
 * Application event which indicates that a user context switch.
 *
 * @author Mark St.Godard
 */
public class AuthenticationSwitchUserEvent extends AbstractAuthenticationEvent {

  @Serial
  private static final long serialVersionUID = 6265996480231793939L;

  private final @Nullable UserDetails targetUser;

  /**
   * Switch user context event constructor
   *
   * @param authentication The current <code>Authentication</code> object
   * @param targetUser The target user
   */
  public AuthenticationSwitchUserEvent(Authentication authentication, @Nullable UserDetails targetUser) {
    super(authentication);
    this.targetUser = targetUser;
  }

  public @Nullable UserDetails getTargetUser() {
    return this.targetUser;
  }

}
