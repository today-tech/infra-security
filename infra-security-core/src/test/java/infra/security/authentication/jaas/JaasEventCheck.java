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

package infra.security.authentication.jaas;

import infra.context.ApplicationListener;

import infra.security.authentication.jaas.event.JaasAuthenticationEvent;
import infra.security.authentication.jaas.event.JaasAuthenticationFailedEvent;
import infra.security.authentication.jaas.event.JaasAuthenticationSuccessEvent;

/**
 * @author Ray Krueger
 */
public class JaasEventCheck implements ApplicationListener<JaasAuthenticationEvent> {

  JaasAuthenticationFailedEvent failedEvent;

  JaasAuthenticationSuccessEvent successEvent;

  @Override
  public void onApplicationEvent(JaasAuthenticationEvent event) {
    if (event instanceof JaasAuthenticationFailedEvent) {
      this.failedEvent = (JaasAuthenticationFailedEvent) event;
    }
    if (event instanceof JaasAuthenticationSuccessEvent) {
      this.successEvent = (JaasAuthenticationSuccessEvent) event;
    }
  }

}
