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
 * Declared in web.xml as
 *
 * <pre>
 * &lt;listener&gt;
 *     &lt;listener-class&gt;infra.security.web.session.HttpSessionEventPublisher&lt;/listener-class&gt;
 * &lt;/listener&gt;
 * </pre>
 *
 * Publishes <code>HttpSessionApplicationEvent</code>s to the Spring Root
 * ApplicationContext. Maps SessionListener.sessionCreated()
 * to {@link HttpSessionCreatedEvent}. Maps
 * SessionListener.sessionDestroyed() to
 * {@link HttpSessionDestroyedEvent}.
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
   * Handles the Session by publishing a {@link HttpSessionCreatedEvent} to the
   * application appContext.
   *
   * @param session Session passed in by the container
   */
  @Override
  public void sessionCreated(Session session) {
    extracted(new HttpSessionCreatedEvent(session));
  }

  /**
   * Handles the Session by publishing a {@link HttpSessionDestroyedEvent} to
   * the application appContext.
   *
   * @param event The Session pass in by the container
   */
  @Override
  public void sessionDestroyed(Session event) {
    extracted(new HttpSessionDestroyedEvent(event));
  }

  /**
   * @inheritDoc
   */
  @Override
  public void sessionIdChanged(Session session, String previousId) {
    extracted(new HttpSessionIdChangedEvent(session, previousId));
  }

  private void extracted(ApplicationEvent e) {
    logger.debug("Publishing event: {}", e);
    eventPublisher.publishEvent(e);
  }

}
