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

import infra.context.ApplicationListener;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.util.ClassUtils;

/**
 * Outputs authentication-related application events to Commons Logging.
 * <p>
 * All authentication events are logged at the warning level.
 *
 * @author Ben Alex
 */
public class LoggerListener implements ApplicationListener<AbstractAuthenticationEvent> {

  private static final Logger logger = LoggerFactory.getLogger(LoggerListener.class);

  /**
   * If set to true, {@link InteractiveAuthenticationSuccessEvent} will be logged
   * (defaults to true)
   */
  private boolean logInteractiveAuthenticationSuccessEvents = true;

  @Override
  public void onApplicationEvent(AbstractAuthenticationEvent event) {
    if (!this.logInteractiveAuthenticationSuccessEvents && event instanceof InteractiveAuthenticationSuccessEvent) {
      return;
    }
    logger.warn(getLogMessage(event));
  }

  private String getLogMessage(AbstractAuthenticationEvent event) {
    StringBuilder builder = new StringBuilder();
    builder.append("Authentication event ");
    builder.append(ClassUtils.getShortName(event.getClass()));
    builder.append(": ");
    builder.append(event.getAuthentication().getName());
    builder.append("; details: ");
    builder.append(event.getAuthentication().getDetails());
    if (event instanceof AbstractAuthenticationFailureEvent) {
      builder.append("; exception: ");
      builder.append(((AbstractAuthenticationFailureEvent) event).getException().getMessage());
    }
    return builder.toString();
  }

  public boolean isLogInteractiveAuthenticationSuccessEvents() {
    return this.logInteractiveAuthenticationSuccessEvents;
  }

  public void setLogInteractiveAuthenticationSuccessEvents(boolean logInteractiveAuthenticationSuccessEvents) {
    this.logInteractiveAuthenticationSuccessEvents = logInteractiveAuthenticationSuccessEvents;
  }

}
