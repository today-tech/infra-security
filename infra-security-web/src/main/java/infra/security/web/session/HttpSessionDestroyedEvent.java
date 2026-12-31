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

import java.util.ArrayList;
import java.util.List;

import infra.security.core.context.SecurityContext;
import infra.security.core.session.SessionDestroyedEvent;
import infra.session.Session;

/**
 * Published by {@link SessionEventPublisher} when the session manager destroys a {@link Session}.
 *
 * @author Ray Krueger
 * @author Luke Taylor
 * @author Rob Winch
 */
@SuppressWarnings("serial")
public class HttpSessionDestroyedEvent extends SessionDestroyedEvent {

  public HttpSessionDestroyedEvent(Session session) {
    super(session);
  }

  public Session getSession() {
    return (Session) getSource();
  }

  @Override
  public List<SecurityContext> getSecurityContexts() {
    Session session = getSession();
    ArrayList<SecurityContext> contexts = new ArrayList<>();
    for (String attributeName : session.getAttributeNames()) {
      Object attributeValue = session.getAttribute(attributeName);
      if (attributeValue instanceof SecurityContext) {
        contexts.add((SecurityContext) attributeValue);
      }
    }
    return contexts;
  }

  @Override
  public String getId() {
    return getSession().getId();
  }

}
