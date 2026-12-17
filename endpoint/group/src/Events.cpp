#include <privmx/endpoint/core/EventVarSerializer.hpp>
#include <privmx/endpoint/core/JsonSerializer.hpp>

#include "privmx/endpoint/group/Events.hpp"
#include "privmx/endpoint/group/GroupException.hpp"
#include "privmx/endpoint/group/VarSerializer.hpp"

using namespace privmx::endpoint;
using namespace privmx::endpoint::group;

std::string GroupCreatedEvent::toJSON() const {
    return core::JsonSerializer<GroupCreatedEvent>::serialize(*this);
}

std::string GroupUpdatedEvent::toJSON() const {
    return core::JsonSerializer<GroupUpdatedEvent>::serialize(*this);
}

std::string GroupDeletedEvent::toJSON() const {
    return core::JsonSerializer<GroupDeletedEvent>::serialize(*this);
}

std::string GroupCustomEvent::toJSON() const {
    return core::JsonSerializer<GroupCustomEvent>::serialize(*this);
}

std::shared_ptr<core::SerializedEvent> GroupCustomEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

std::shared_ptr<core::SerializedEvent> GroupCreatedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

std::shared_ptr<core::SerializedEvent> GroupUpdatedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

std::shared_ptr<core::SerializedEvent> GroupDeletedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

bool Events::isGroupCreatedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "groupCreated";
}

GroupCreatedEvent Events::extractGroupCreatedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<GroupCreatedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractGroupCreatedEventException();
    }
    return *event;
}

bool Events::isGroupUpdatedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "groupUpdated";
}

GroupUpdatedEvent Events::extractGroupUpdatedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<GroupUpdatedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractGroupUpdatedEventException();
    }
    return *event;
}

bool Events::isGroupCustomEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "groupCustom";
}

GroupCustomEvent Events::extractGroupCustomEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<GroupCustomEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractGroupCustomEventException();
    }
    return *event;
}

bool Events::isGroupDeletedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "groupDeleted";
}

GroupDeletedEvent Events::extractGroupDeletedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<GroupDeletedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractGroupDeletedEventException();
    }
    return *event;
}

std::string SpaceCreatedEvent::toJSON() const {
    return core::JsonSerializer<SpaceCreatedEvent>::serialize(*this);
}

std::shared_ptr<core::SerializedEvent> SpaceCreatedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

bool Events::isSpaceCreatedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "spaceCreated";
}

SpaceCreatedEvent Events::extractSpaceCreatedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<SpaceCreatedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractSpaceCreatedEventException();
    }
    return *event;
}

std::string SpaceUpdatedEvent::toJSON() const {
    return core::JsonSerializer<SpaceUpdatedEvent>::serialize(*this);
}

std::shared_ptr<core::SerializedEvent> SpaceUpdatedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

bool Events::isSpaceUpdatedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "spaceUpdated";
}

SpaceUpdatedEvent Events::extractSpaceUpdatedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<SpaceUpdatedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractSpaceUpdatedEventException();
    }
    return *event;
}

std::string SpaceDeletedEvent::toJSON() const {
    return core::JsonSerializer<SpaceDeletedEvent>::serialize(*this);
}

std::shared_ptr<core::SerializedEvent> SpaceDeletedEvent::serialize() const {
    return std::make_shared<core::SerializedEvent>(
        core::SerializedEvent{core::EventVarSerializer::getInstance()->serialize(*this)}
    );
}

bool Events::isSpaceDeletedEvent(const core::EventHolder& eventHolder) {
    return eventHolder.type() == "spaceDeleted";
}

SpaceDeletedEvent Events::extractSpaceDeletedEvent(const core::EventHolder& eventHolder) {
    auto event = std::dynamic_pointer_cast<SpaceDeletedEvent>(eventHolder.get());
    if (!event) {
        throw CannotExtractSpaceDeletedEventException();
    }
    return *event;
}
