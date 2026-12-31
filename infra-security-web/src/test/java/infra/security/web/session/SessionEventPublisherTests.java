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

import org.junit.jupiter.api.Test;

import infra.web.mock.MockSession;
import infra.web.mock.support.GenericMockWebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link SessionEventPublisher}.
 *
 * @author Ray Krueger
 */
class SessionEventPublisherTests {

  /**
   * It's not that complicated so we'll just run it straight through here.
   */
  @Test
  public void publishedEventIsReceivedByListener() {
    GenericMockWebApplicationContext context = new GenericMockWebApplicationContext();
    SessionEventPublisher publisher = new SessionEventPublisher(context);
    context.registerSingleton("listener", MockApplicationListener.class, null);
    context.refresh();
    MockSession session = new MockSession();
    MockApplicationListener listener = (MockApplicationListener) context.getBean("listener");
    publisher.sessionCreated(session);
    assertThat(listener.getCreatedEvent()).isNotNull();
    assertThat(listener.getDestroyedEvent()).isNull();
    assertThat(listener.getCreatedEvent().getSession()).isEqualTo(session);
    listener.setCreatedEvent(null);
    listener.setDestroyedEvent(null);
    publisher.sessionDestroyed(session);
    assertThat(listener.getDestroyedEvent()).isNotNull();
    assertThat(listener.getCreatedEvent()).isNull();
    assertThat(listener.getDestroyedEvent().getSession()).isEqualTo(session);
    publisher.sessionIdChanged(session, "oldSessionId");
    assertThat(listener.getSessionIdChangedEvent()).isNotNull();
    assertThat(listener.getSessionIdChangedEvent().getOldSessionId()).isEqualTo("oldSessionId");
    listener.setSessionIdChangedEvent(null);
  }

  @Test
  public void publishedEventIsReceivedByListenerChildContext() {
    GenericMockWebApplicationContext context = new GenericMockWebApplicationContext();
    SessionEventPublisher publisher = new SessionEventPublisher(context);
    context.registerSingleton("listener", MockApplicationListener.class, null);
    context.refresh();
    MockSession session = new MockSession();
    MockApplicationListener listener = (MockApplicationListener) context.getBean("listener");
    publisher.sessionCreated(session);
    assertThat(listener.getCreatedEvent()).isNotNull();
    assertThat(listener.getDestroyedEvent()).isNull();
    assertThat(listener.getCreatedEvent().getSession()).isEqualTo(session);
    listener.setCreatedEvent(null);
    listener.setDestroyedEvent(null);
    publisher.sessionDestroyed(session);
    assertThat(listener.getDestroyedEvent()).isNotNull();
    assertThat(listener.getCreatedEvent()).isNull();
    assertThat(listener.getDestroyedEvent().getSession()).isEqualTo(session);
    publisher.sessionIdChanged(session, "oldSessionId");
    assertThat(listener.getSessionIdChangedEvent()).isNotNull();
    assertThat(listener.getSessionIdChangedEvent().getOldSessionId()).isEqualTo("oldSessionId");
    listener.setSessionIdChangedEvent(null);
  }

}
