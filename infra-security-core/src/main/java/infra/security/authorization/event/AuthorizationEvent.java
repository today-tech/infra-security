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

package infra.security.authorization.event;

import java.io.Serial;
import java.util.function.Supplier;

import infra.context.ApplicationEvent;
import infra.util.Assert;
import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;

/**
 * A parent class for {@link AuthorizationGrantedEvent} and
 * {@link AuthorizationDeniedEvent}.
 *
 * @author Josh Cummings
 */
@SuppressWarnings("serial")
public class AuthorizationEvent extends ApplicationEvent {

  @Serial
  private static final long serialVersionUID = -9053927371500241295L;

  private final Supplier<Authentication> authentication;

  private final AuthorizationResult result;

  /**
   * Construct an {@link AuthorizationEvent}
   *
   * @param authentication the principal requiring access
   * @param object the object to which access was requested
   * @param result whether authorization was granted or denied
   */
  public AuthorizationEvent(Supplier<Authentication> authentication, Object object, AuthorizationDecision result) {
    super(object);
    Assert.notNull(authentication, "authentication supplier is required");
    this.authentication = authentication;
    this.result = result;
  }

  /**
   * Construct an {@link AuthorizationEvent}
   *
   * @param authentication the principal requiring access
   * @param object the object to which access was requested
   * @param result whether authorization was granted or denied
   */
  public AuthorizationEvent(Supplier<Authentication> authentication, Object object, AuthorizationResult result) {
    super(object);
    Assert.notNull(authentication, "authentication supplier is required");
    this.authentication = authentication;
    this.result = result;
  }

  /**
   * Get the principal requiring access
   *
   * @return the principal requiring access
   */
  public Supplier<Authentication> getAuthentication() {
    return this.authentication;
  }

  /**
   * Get the object to which access was requested
   *
   * @return the object to which access was requested
   */
  public Object getObject() {
    return getSource();
  }

  /**
   * Get the response to the principal's request
   *
   * @return the response to the principal's request
   */
  public AuthorizationResult getAuthorizationResult() {
    return this.result;
  }

}
