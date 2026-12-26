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

package infra.security.authentication.jaas.event;

import java.io.Serial;

import infra.security.authentication.jaas.JaasAuthenticationProvider;
import infra.security.core.Authentication;

/**
 * Fired by the
 * {@link JaasAuthenticationProvider
 * JaasAuthenticationProvider} after successfully logging the user into the LoginContext,
 * handling all callbacks, and calling all AuthorityGranters.
 *
 * @author Ray Krueger
 */
public class JaasAuthenticationSuccessEvent extends JaasAuthenticationEvent {

  @Serial
  private static final long serialVersionUID = 2236826715750256181L;

  public JaasAuthenticationSuccessEvent(Authentication auth) {
    super(auth);
  }

}
