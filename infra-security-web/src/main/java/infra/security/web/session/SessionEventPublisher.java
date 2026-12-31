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

package infra.security.web.session;

import infra.context.ApplicationEvent;
import infra.context.ApplicationEventPublisher;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.session.Session;
import infra.session.SessionListener;

/**
 * Publishes session lifecycle events through the configured {@link ApplicationEventPublisher}.
 * Register this listener with the session manager to publish {@link HttpSessionCreatedEvent},
 * {@link HttpSessionDestroyedEvent}, and {@link HttpSessionIdChangedEvent}.
 *
 * @author Ray Krueger
 */
public class SessionEventPublisher implements SessionListener {

  private static final Logger logger = LoggerFactory.getLogger(SessionEventPublisher.class);

  private final ApplicationEventPublisher eventPublisher;

  public SessionEventPublisher(ApplicationEventPublisher eventPublisher) {
    this.eventPublisher = eventPublisher;
  }

  /**
   * Publishes an {@link HttpSessionCreatedEvent}.
   *
   * @param session the newly created session
   */
  @Override
  public void sessionCreated(Session session) {
    extracted(new HttpSessionCreatedEvent(session));
  }

  /**
   * Publishes an {@link HttpSessionDestroyedEvent}.
   *
   * @param event the destroyed session
   */
  @Override
  public void sessionDestroyed(Session event) {
    extracted(new HttpSessionDestroyedEvent(event));
  }

  @Override
  public void sessionIdChanged(Session session, String previousId) {
    extracted(new HttpSessionIdChangedEvent(session, previousId));
  }

  private void extracted(ApplicationEvent e) {
    logger.debug("Publishing event: {}", e);
    eventPublisher.publishEvent(e);
  }

}
