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

package infra.security.authentication.event;

import java.io.Serial;

import infra.util.Assert;
import infra.security.core.Authentication;

/**
 * Indicates an interactive authentication was successful.
 * <P>
 * The <code>ApplicationEvent</code>'s <code>source</code> will be the
 * <code>Authentication</code> object.
 * </p>
 * <p>
 * This does not extend from <code>AuthenticationSuccessEvent</code> to avoid duplicate
 * <code>AuthenticationSuccessEvent</code>s being sent to any listeners.
 * </p>
 *
 * @author Ben Alex
 */
public class InteractiveAuthenticationSuccessEvent extends AbstractAuthenticationEvent {

  @Serial
  private static final long serialVersionUID = -1990271553478571709L;

  private final Class<?> generatedBy;

  public InteractiveAuthenticationSuccessEvent(Authentication authentication, Class<?> generatedBy) {
    super(authentication);
    Assert.notNull(generatedBy, "generatedBy is required");
    this.generatedBy = generatedBy;
  }

  /**
   * Getter for the <code>Class</code> that generated this event. This can be useful for
   * generating additional logging information.
   *
   * @return the class
   */
  public Class<?> getGeneratedBy() {
    return this.generatedBy;
  }

}
